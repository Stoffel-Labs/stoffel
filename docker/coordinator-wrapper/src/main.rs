use std::fs;
use std::sync::Arc;

use async_trait::async_trait;
use clap::Parser;
use jsonrpsee::{core::RpcResult, server::RpcModule};
use stoffel_mpc_coordinator_off_chain::{
    ClientIdentity, CoordinatorAdmissionRPCServer, CoordinatorRPCBaseServer,
    CoordinatorRPCServerConnectionBase, CoordinatorRPCServerSharedBase, ExecutionRegistration,
    InputAssignment, InputClientRange, OffChainCoordinatorServer, StoffelCoordinatorRPCServer,
};
use stoffel_mpc_coordinator_shared::rpc::RPCServerConnection;
use stoffel_mpc_coordinator_shared::self_signed_certs::{parse_ca_root, CohortTrust};
use stoffel_mpc_coordinator_shared::{ExecutionId, Round};
use tokio::sync::Mutex;
use x509_parser::prelude::*;

#[derive(Parser, Debug)]
#[command(
    author,
    version,
    about,
    long_about = "Run one long-lived off-chain coordinator. Executions are registered dynamically \
or optionally pre-registered with --execution-id."
)]
struct Args {
    #[arg(long, requires = "execution_id")]
    hash: Option<String>,

    #[arg(long, value_parser = parse_nonzero_execution_id)]
    execution_id: Option<ExecutionId>,

    #[arg(long, value_delimiter = ',', num_args = 1..)]
    initial_mpc_nodes: Vec<String>,

    #[arg(long)]
    server_cert: String,

    #[arg(long)]
    server_key: String,

    #[arg(long)]
    n: u64,

    #[arg(long)]
    t: u64,

    #[arg(long, default_value_t = 0)]
    n_inputs: u64,

    #[arg(long, value_delimiter = ',', num_args = 0..)]
    output_clients: Vec<String>,

    /// Client certificates assigned to input indices, in global index order.
    #[arg(long, value_delimiter = ',', num_args = 0..)]
    input_clients: Vec<String>,

    #[arg(long, default_value = "honeybadger")]
    mpc_backend: String,

    #[arg(long, default_value = "0.0.0.0")]
    bind_addr: String,

    #[arg(long, default_value_t = 31415)]
    port: u16,

    /// Optional TLS WebSocket address for signed browser-client RPC.
    #[arg(long, requires_all = ["browser_cert", "browser_key", "webauthn_rp_id"])]
    browser_bind_addr: Option<std::net::SocketAddr>,

    /// PEM certificate chain for the browser TLS listener.
    #[arg(long, requires = "browser_bind_addr")]
    browser_cert: Option<String>,

    /// PEM private key for the browser TLS listener.
    #[arg(long, requires = "browser_bind_addr")]
    browser_key: Option<String>,

    /// WebAuthn relying-party hostname served by the browser application.
    #[arg(long, requires = "browser_bind_addr")]
    webauthn_rp_id: Option<String>,

    /// Pinned cohort CA root certificate (PEM or DER). The native mTLS listener then accepts
    /// only client certificates (clients and MPC parties) issued under this root. Required when
    /// --bind-addr is not a loopback address, unless --allow-self-signed-cohort is given.
    #[arg(long, conflicts_with = "allow_self_signed_cohort")]
    cohort_ca_root: Option<String>,

    /// Accept any self-signed client certificate on the native mTLS listener. Verifies nothing
    /// beyond key possession; local development only. Implied when --bind-addr is a loopback
    /// address and --cohort-ca-root is not given.
    #[arg(long)]
    allow_self_signed_cohort: bool,
}

/// Resolves how the native listener authenticates client certificates.
fn cohort_trust(args: &Args) -> Result<CohortTrust, String> {
    if let Some(path) = &args.cohort_ca_root {
        let bytes = fs::read(path).map_err(|e| format!("read --cohort-ca-root {path}: {e}"))?;
        let root = parse_ca_root(&bytes).map_err(|e| format!("--cohort-ca-root {path}: {e}"))?;
        return Ok(CohortTrust::PinnedRoot(root));
    }
    let loopback = args.bind_addr.eq_ignore_ascii_case("localhost")
        || args
            .bind_addr
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    if args.allow_self_signed_cohort || loopback {
        return Ok(CohortTrust::DevSelfSigned);
    }
    Err(format!(
        "listening on non-loopback address '{}' requires --cohort-ca-root <path> to authenticate \
         client certificates (or --allow-self-signed-cohort for local development only)",
        args.bind_addr
    ))
}

fn parse_nonzero_execution_id(value: &str) -> Result<ExecutionId, String> {
    let execution_id = value.parse::<ExecutionId>()?;
    if execution_id.is_zero() {
        return Err("execution ID must be nonzero".to_owned());
    }
    Ok(execution_id)
}

#[derive(Clone)]
struct CoordinatorConnection {
    base: CoordinatorRPCServerConnectionBase,
}

impl RPCServerConnection for CoordinatorConnection {
    type Internal = CoordinatorRPCServerSharedBase;

    fn new(internal: Arc<Mutex<Self::Internal>>, id: ClientIdentity) -> Self {
        Self {
            base: CoordinatorRPCServerConnectionBase::new(internal, id),
        }
    }

    fn into_rpc(self) -> RpcModule<Self> {
        let mut rpc = StoffelCoordinatorRPCServer::into_rpc(self.clone());
        rpc.merge(CoordinatorRPCBaseServer::into_rpc(self.base.clone()))
            .expect("merge coordinator RPC modules");
        // Open admission: parties register open executions, and native clients bind slots.
        rpc.merge(CoordinatorAdmissionRPCServer::into_rpc(self.base))
            .expect("merge coordinator admission RPC module");
        rpc
    }
}

#[async_trait]
impl StoffelCoordinatorRPCServer for CoordinatorConnection {
    async fn start_preprocessing(&self, execution_id: ExecutionId) -> RpcResult<()> {
        self.base
            .transition(execution_id, Round::Preprocessing)
            .await
    }

    async fn reserve_input_masks(&self, execution_id: ExecutionId) -> RpcResult<()> {
        self.base
            .transition(execution_id, Round::InputMaskReservation)
            .await
    }

    async fn collect_inputs(&self, execution_id: ExecutionId) -> RpcResult<()> {
        self.base
            .transition(execution_id, Round::InputCollection)
            .await
    }

    async fn start_mpc(&self, execution_id: ExecutionId) -> RpcResult<()> {
        self.base
            .transition(execution_id, Round::MPCExecution)
            .await
    }

    async fn send_output(&self, execution_id: ExecutionId) -> RpcResult<()> {
        self.base
            .transition(execution_id, Round::OutputDistribution)
            .await
    }

    async fn finalize(&self, execution_id: ExecutionId) -> RpcResult<()> {
        self.base
            .transition(execution_id, Round::ProgramFinished)
            .await
    }
}

#[tokio::main]
async fn main() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("install rustls crypto provider");

    let args = Args::parse();
    let cohort_trust = cohort_trust(&args).unwrap_or_else(|error| {
        eprintln!("Error: {error}");
        std::process::exit(2);
    });
    let public_keys = parse_public_keys(&args.initial_mpc_nodes);
    let input_assignment = parse_input_assignment(&args.input_clients);
    let assigned_inputs = input_assignment
        .ranges
        .iter()
        .map(|range| range.count)
        .sum::<u64>();
    if !input_assignment.ranges.is_empty() && assigned_inputs != args.n_inputs {
        panic!(
            "--input-clients supplied {} identities for --n-inputs {}",
            assigned_inputs, args.n_inputs
        );
    }
    let mut state = CoordinatorRPCServerSharedBase::new(args.n, args.t, public_keys)
        .expect("invalid coordinator roster");
    if let Some(execution_id) = args.execution_id {
        let program_hash = hex::decode(
            args.hash
                .as_deref()
                .expect("--hash is required with --execution-id"),
        )
        .expect("invalid hash")
        .try_into()
        .expect("hash must be 32 bytes");
        let min_output_shares = match args.mpc_backend.as_str() {
            "honeybadger" | "hb" => 2 * args.t + 1,
            "avss" => args.t + 1,
            other => panic!("unsupported --mpc-backend {other:?}"),
        };
        state
            .register_execution(ExecutionRegistration {
                execution_id,
                program_hash,
                n_inputs: args.n_inputs,
                output_clients: parse_public_keys(&args.output_clients),
                input_assignment,
                min_output_shares,
            })
            .expect("invalid initial execution");
    }

    let cert = fs::read(&args.server_cert).expect("could not read server cert");
    let key = fs::read(&args.server_key).expect("could not read server key");
    let coord = if let Some(browser_bind_addr) = args.browser_bind_addr {
        let browser_cert = fs::read(args.browser_cert.as_ref().expect("--browser-cert required"))
            .expect("could not read browser TLS certificate chain");
        let browser_key = fs::read(args.browser_key.as_ref().expect("--browser-key required"))
            .expect("could not read browser TLS key");
        OffChainCoordinatorServer::<CoordinatorConnection>::start_coord_with_browser_tls_and_client_identity(
            state,
            &args.bind_addr,
            args.port,
            cert,
            key,
            &browser_bind_addr.ip().to_string(),
            browser_bind_addr.port(),
            browser_cert,
            browser_key,
            args.webauthn_rp_id
                .as_deref()
                .expect("--webauthn-rp-id required"),
            None,
            cohort_trust,
        )
        .await
    } else {
        OffChainCoordinatorServer::<CoordinatorConnection>::start_coord_with_client_identity(
            state,
            &args.bind_addr,
            args.port,
            args.t,
            cert,
            key,
            cohort_trust,
        )
        .await
    }
    .expect("failed to start coordinator");

    println!("Listening on {}:{}", args.bind_addr, args.port);
    if let Some(browser_bind_addr) = args.browser_bind_addr {
        println!("Browser RPC listening on {browser_bind_addr}");
    }
    wait_for_shutdown_signal().await;
    coord.shutdown().await;
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.expect("install SIGINT handler"),
            _ = terminate.recv() => {}
        }
    }

    #[cfg(not(unix))]
    tokio::signal::ctrl_c()
        .await
        .expect("install interrupt handler");
}

fn parse_public_keys(cert_files: &[String]) -> Vec<Vec<u8>> {
    cert_files
        .iter()
        .map(|cert_file| {
            let cert_der = fs::read(cert_file)
                .unwrap_or_else(|_| panic!("could not read certificate file {cert_file}"));
            let (_, parsed_cert) = X509Certificate::from_der(&cert_der)
                .unwrap_or_else(|_| panic!("failed to parse X.509 certificate {cert_file}"));
            parsed_cert.public_key().subject_public_key.data.to_vec()
        })
        .collect()
}

fn parse_input_assignment(cert_files: &[String]) -> InputAssignment {
    let mut clients = Vec::<ClientIdentity>::new();
    let mut client_indices = std::collections::HashMap::<ClientIdentity, u32>::new();
    let mut ranges = Vec::<InputClientRange>::new();
    for client in parse_public_keys(cert_files) {
        let client_index = match client_indices.get(&client) {
            Some(index) => *index,
            None => {
                let index = u32::try_from(clients.len())
                    .expect("input client count exceeds the coordinator wire format");
                clients.push(client.clone());
                client_indices.insert(client, index);
                index
            }
        };
        if let Some(range) = ranges
            .last_mut()
            .filter(|range| range.client_index == client_index)
        {
            range.count += 1;
        } else {
            ranges.push(InputClientRange {
                client_index,
                count: 1,
            });
        }
    }
    InputAssignment { clients, ranges }
}

#[cfg(test)]
mod tests {
    use super::Args;
    use clap::Parser;

    fn required_args() -> Vec<&'static str> {
        vec![
            "coordinator",
            "--server-cert",
            "cert.der",
            "--server-key",
            "key.der",
            "--n",
            "5",
            "--t",
            "1",
        ]
    }

    #[test]
    fn native_listener_does_not_require_browser_credentials() {
        assert!(Args::try_parse_from(required_args()).is_ok());
    }

    #[test]
    fn browser_listener_requires_tls_and_relying_party() {
        let mut args = required_args();
        args.extend(["--browser-bind-addr", "127.0.0.1:31416"]);
        assert!(Args::try_parse_from(args).is_err());
    }

    #[test]
    fn browser_listener_accepts_complete_tls_configuration() {
        let mut args = required_args();
        args.extend([
            "--browser-bind-addr",
            "127.0.0.1:31416",
            "--browser-cert",
            "cert.pem",
            "--browser-key",
            "key.pem",
            "--webauthn-rp-id",
            "localhost",
        ]);
        assert!(Args::try_parse_from(args).is_ok());
    }
}
