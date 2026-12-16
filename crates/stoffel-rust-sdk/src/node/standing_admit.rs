//! Admit executions onto a running standing mesh from outside its node processes.
//!
//! The coordinator is the only party that starts executions: it mints each one's
//! identity and publishes it to the nodes. [`StandingAdmitter`] asks it to, over a
//! connection authenticated with one of the operator certificates the coordinator was
//! started with, which is the whole authorization. Any number of processes can admit onto
//! the same mesh at once.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use stoffel_mpc_coordinator_off_chain::{CoordinatorLink, ExecutionRequest};
use stoffel_mpc_coordinator_shared::{CoordinatorError, ExecutionId as CoordinatorExecutionId};
use stoffel_mpc_coordinator_shared::{NodeRoster, SpkiDer};
use stoffel_vm::net::session::ExecutionId;

#[derive(Debug, thiserror::Error)]
pub enum StandingAdmitError {
    #[error("standing admission IO error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("the mesh's coordinator refused: {0}")]
    Coordinator(#[from] CoordinatorError),
    #[error("timed out after {timeout:?} waiting for the mesh's coordinator at {coordinator}")]
    Timeout {
        coordinator: SocketAddr,
        timeout: Duration,
    },
}

pub type StandingAdmitResult<T> = Result<T, StandingAdmitError>;

/// Submits executions to one standing mesh's coordinator as its operator.
#[derive(Debug, Clone)]
pub struct StandingAdmitter {
    pub coordinator: SocketAddr,
    /// The coordinator's certificate, whose key every connection pins.
    pub coordinator_cert: PathBuf,
    pub operator_cert: PathBuf,
    pub operator_key: PathBuf,
}

impl StandingAdmitter {
    /// The key the coordinator is pinned to.
    pub fn coordinator_spki(&self) -> StandingAdmitResult<SpkiDer> {
        SpkiDer::from_certificate_der(&read(&self.coordinator_cert)?)
            .map_err(|error| StandingAdmitError::Coordinator(error.into()))
    }

    /// Open a pinned connection as the operator. It also fetches and verifies the roster. A mesh
    /// runs on this machine with self-signed certificates, so the pin is what authenticates it.
    async fn connect(&self) -> StandingAdmitResult<CoordinatorLink> {
        Ok(CoordinatorLink::connect(
            &self.coordinator.ip().to_string(),
            self.coordinator.port(),
            &self.coordinator_spki()?,
            None,
            read(&self.operator_cert)?,
            read(&self.operator_key)?,
        )
        .await?)
    }

    /// Submit one execution. The coordinator mints its identity and publishes it to every node
    /// before this returns; also returns the node roster the clients pin.
    pub async fn admit(
        &self,
        request: ExecutionRequest,
        timeout: Duration,
    ) -> StandingAdmitResult<(ExecutionId, NodeRoster)> {
        self.within(timeout, async {
            let link = self.connect().await?;
            let registered = link.submit_execution(request).await?;
            Ok((
                ExecutionId::from_bytes(*registered.execution_id.as_bytes()),
                link.node_roster().clone(),
            ))
        })
        .await
    }

    /// Have the coordinator abort an execution on every node.
    pub async fn cancel(
        &self,
        execution_id: ExecutionId,
        timeout: Duration,
    ) -> StandingAdmitResult<()> {
        self.within(timeout, async {
            let link = self.connect().await?;
            link.abort_execution(CoordinatorExecutionId::from_bytes(*execution_id.as_bytes()))
                .await?;
            Ok(())
        })
        .await
    }

    async fn within<T>(
        &self,
        timeout: Duration,
        operation: impl std::future::Future<Output = StandingAdmitResult<T>>,
    ) -> StandingAdmitResult<T> {
        tokio::time::timeout(timeout, operation)
            .await
            .unwrap_or(Err(StandingAdmitError::Timeout {
                coordinator: self.coordinator,
                timeout,
            }))
    }
}

fn read(path: &std::path::Path) -> StandingAdmitResult<Vec<u8>> {
    std::fs::read(path).map_err(|source| StandingAdmitError::Io {
        path: path.to_owned(),
        source,
    })
}
