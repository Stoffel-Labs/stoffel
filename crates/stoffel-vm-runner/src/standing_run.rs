//! Run one execution on a running standing mesh: admit it, drive every client
//! slot of the program, and return what the clients received.
//!
//! The clients are the same off-chain clients [`crate::LocalCoordinatorRunner`]
//! drives, so a program behaves the same under `--local` and on a mesh.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use stoffel_vm::net::session::ExecutionId;
use stoffel_vm::net::{
    encode_execution_frame, ExecutionMessageKind, MpcBackendKind, EXECUTION_CLIENT_ROUTE_HELLO_V1,
};
use stoffelnet::transports::quic::QuicNetworkManager;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::local_runner::{
    run_avss_offchain_client_for_curve, run_honeybadger_offchain_client, LocalClientIdentity,
    LocalClientRunContext,
};
use crate::standing_control::{StandingProgram, StandingProgramCatalog};
use crate::{
    AdmitTimeouts, ClientOutputRecord, LocalClientInput, LocalCoordinatorRunnerError,
    StandingAdmissionModeV1, StandingAdmitError, StandingClientAdmissionV1, StandingMeshInfo,
};

const ROUTE_ATTEMPTS: usize = 10;
const ROUTE_RETRY_DELAY: Duration = Duration::from_millis(250);

#[derive(Debug, thiserror::Error)]
pub enum StandingRunError {
    #[error("{0}")]
    Program(String),
    #[error("{0}")]
    Inputs(String),
    #[error("admission failed: {0}")]
    Admission(#[from] StandingAdmitError),
    #[error("execution {execution_id}: {source}")]
    Client {
        execution_id: ExecutionId,
        #[source]
        source: LocalCoordinatorRunnerError,
    },
    #[error("execution {execution_id}: {detail}")]
    Result {
        execution_id: ExecutionId,
        detail: String,
    },
    #[error("execution {execution_id}: timed out after {timeout:?}")]
    Timeout {
        execution_id: ExecutionId,
        timeout: Duration,
    },
}

pub type StandingRunResult<T> = Result<T, StandingRunError>;

#[derive(Debug, Clone, Copy)]
pub struct StandingRunTimeouts {
    pub admission: AdmitTimeouts,
    /// From admission until every client has its outputs.
    pub execution: Duration,
}

impl Default for StandingRunTimeouts {
    fn default() -> Self {
        Self {
            admission: AdmitTimeouts::default(),
            execution: Duration::from_secs(180),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StandingRunOutput {
    pub execution_id: ExecutionId,
    /// The VM's return value as every party printed it, in the same form as
    /// [`crate::LocalCoordinatorRunOutput::consistent_returned_values`].
    pub returned_value: String,
    /// Outputs of every client slot that receives any, by slot.
    pub client_outputs: Vec<ClientOutputRecord>,
}

/// What to run on the mesh.
#[derive(Debug, Clone)]
pub struct StandingRunRequest {
    pub program_id: [u8; 32],
    pub entry: String,
    /// Raw field inputs per client slot, as for
    /// [`crate::LocalCoordinatorRunnerBuilder::client_inputs`].
    pub client_inputs: Vec<LocalClientInput>,
    /// Output counts for slots whose outputs the program does not declare.
    pub client_output_counts: HashMap<u64, u64>,
    pub timeouts: StandingRunTimeouts,
}

/// Admit `request` on the mesh described by `info` and drive its clients.
/// Cancels the execution if any client fails.
pub async fn run_on_standing_mesh(
    info: &StandingMeshInfo,
    request: StandingRunRequest,
) -> StandingRunResult<StandingRunOutput> {
    run_on_standing_mesh_with_admission(info, request, StandingAdmissionModeV1::PreRegistered).await
}

/// [`run_on_standing_mesh`] under a chosen admission mode. Under
/// [`StandingAdmissionModeV1::Open`] no client is named: each client gets a fresh identity that
/// the mesh has never seen and binds its own slot with the coordinator before taking part.
pub async fn run_on_standing_mesh_with_admission(
    info: &StandingMeshInfo,
    request: StandingRunRequest,
    admission: StandingAdmissionModeV1,
) -> StandingRunResult<StandingRunOutput> {
    // The clients open TLS connections; a process that has not chosen a
    // provider yet would panic there.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let program = load_program(info, request.program_id)?;
    // Open-admission client identities live here until every client is done.
    let fresh_identities = match admission {
        StandingAdmissionModeV1::Open => Some(tempfile::tempdir().map_err(|error| {
            StandingRunError::Program(format!("create client identity directory: {error}"))
        })?),
        StandingAdmissionModeV1::PreRegistered => None,
    };
    let open = fresh_identities.is_some();
    let clients = plan_clients(
        info,
        &program,
        &request,
        fresh_identities.as_ref().map(|dir| dir.path()),
    )?;

    let admitter = info.admitter();
    let execution_id = if open {
        admitter
            .admit_open(
                request.program_id,
                &request.entry,
                request.timeouts.admission,
            )
            .await?
    } else {
        let roster = clients
            .iter()
            .map(|client| StandingClientAdmissionV1 {
                certificate: format!("client{}.crt", client.client_slot),
                manifest_slot: client.client_slot as usize,
            })
            .collect();
        admitter
            .admit(
                request.program_id,
                &request.entry,
                roster,
                request.timeouts.admission,
            )
            .await?
    };
    eprintln!("[stoffel] admitted execution {execution_id}");

    let deadline = Instant::now() + request.timeouts.execution;
    let result = async {
        let client_outputs = drive_clients(
            info,
            &program,
            execution_id,
            clients,
            deadline,
            request.timeouts,
        )
        .await?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        admitter
            .wait_until_completed(execution_id, remaining)
            .await?;
        let returned_value = collect_returned_value(info, execution_id)?;
        Ok(StandingRunOutput {
            execution_id,
            returned_value,
            client_outputs,
        })
    }
    .await;
    if result.is_err() {
        let _ = admitter
            .cancel(execution_id, request.timeouts.admission.acknowledgement)
            .await;
    }
    result
}

/// Read the VM return every party recorded for `execution_id`, require them to
/// agree, and remove the records.
fn collect_returned_value(
    info: &StandingMeshInfo,
    execution_id: ExecutionId,
) -> StandingRunResult<String> {
    let mut returned = Vec::with_capacity(info.parties);
    for party in 0..info.parties {
        let path = info
            .layout
            .result_dir(party)
            .join(format!("{execution_id}.txt"));
        let value = std::fs::read_to_string(&path).map_err(|error| StandingRunError::Result {
            execution_id,
            detail: format!(
                "party {party} recorded no result at {}: {error}",
                path.display()
            ),
        })?;
        let _ = std::fs::remove_file(&path);
        returned.push(value);
    }
    if returned.iter().any(|value| *value != returned[0]) {
        return Err(StandingRunError::Result {
            execution_id,
            detail: format!("parties returned different values: {returned:?}"),
        });
    }
    Ok(returned.swap_remove(0))
}

fn load_program(
    info: &StandingMeshInfo,
    program_id: [u8; 32],
) -> StandingRunResult<Arc<StandingProgram>> {
    // Reading leniently is fine: the nodes decided at startup which programs
    // they accept, and admission is refused for any other.
    let catalog =
        StandingProgramCatalog::load_with_dynamic_preprocessing(&info.layout.programs_dir())
            .map_err(|error| StandingRunError::Program(error.to_string()))?;
    catalog.get(&program_id).ok_or_else(|| {
        StandingRunError::Program(format!(
            "program {} was not installed when the mesh started; restart the mesh with it",
            hex::encode(program_id)
        ))
    })
}

/// One client per manifest slot, in slot order, which is also the order the
/// nodes number input clients in when they register the execution with the
/// coordinator. Each input client's reserved index block follows from that
/// order.
///
/// With `fresh_identity_dir`, the execution is open: every client gets a new
/// identity written there instead of the mesh's identity for its slot, and
/// binds its slot with the coordinator itself.
fn plan_clients(
    info: &StandingMeshInfo,
    program: &StandingProgram,
    request: &StandingRunRequest,
    fresh_identity_dir: Option<&std::path::Path>,
) -> StandingRunResult<Vec<LocalClientIdentity>> {
    let schemas = program
        .client_io_manifest
        .clients
        .iter()
        .map(|schema| (schema.client_slot, schema))
        .collect::<BTreeMap<_, _>>();
    let mut inputs = BTreeMap::new();
    for input in &request.client_inputs {
        let Some(schema) = schemas.get(&input.client_slot) else {
            return Err(StandingRunError::Inputs(format!(
                "the program has no client slot {}",
                input.client_slot
            )));
        };
        if input.values.len() != schema.inputs.len() {
            return Err(StandingRunError::Inputs(format!(
                "client slot {} takes {} input(s), got {}",
                input.client_slot,
                schema.inputs.len(),
                input.values.len()
            )));
        }
        if inputs.insert(input.client_slot, input.clone()).is_some() {
            return Err(StandingRunError::Inputs(format!(
                "client slot {} has inputs more than once",
                input.client_slot
            )));
        }
    }

    let mut next_input_index = 0u64;
    let mut clients = Vec::with_capacity(schemas.len());
    for (&slot, schema) in &schemas {
        if fresh_identity_dir.is_none() && !info.client_slots.contains(&slot) {
            return Err(StandingRunError::Program(format!(
                "the mesh has no identity for client slot {slot}; restart it so it creates one"
            )));
        }
        let input = match inputs.remove(&slot) {
            Some(input) => input,
            None if schema.inputs.is_empty() => LocalClientInput::raw(slot, Vec::<String>::new()),
            None => {
                return Err(StandingRunError::Inputs(format!(
                    "client slot {slot} takes {} input(s); pass them with --client-input {slot}=…",
                    schema.inputs.len()
                )))
            }
        };
        let output_count = match schema.outputs.len() as u64 {
            0 => request
                .client_output_counts
                .get(&slot)
                .copied()
                .unwrap_or(0),
            declared => declared,
        };
        let (cert_path, key_path, cert_der) = match fresh_identity_dir {
            Some(dir) => fresh_client_identity(dir, slot)?,
            None => {
                let cert_path = info.layout.client_cert_path(slot);
                let cert_der = std::fs::read(&cert_path).map_err(|error| {
                    StandingRunError::Program(format!("read {}: {error}", cert_path.display()))
                })?;
                (cert_path, info.layout.client_key_path(slot), cert_der)
            }
        };
        clients.push(LocalClientIdentity {
            input,
            key_path,
            cert_path,
            cert_der,
            reserved_index_start: next_input_index,
            client_slot: slot,
            output_count,
            associate_slot: fresh_identity_dir.is_some(),
        });
        next_input_index += schema.inputs.len() as u64;
    }
    Ok(clients)
}

/// A new self-signed P-256 client identity for `slot`, written to `dir`.
fn fresh_client_identity(
    dir: &std::path::Path,
    slot: u64,
) -> StandingRunResult<(std::path::PathBuf, std::path::PathBuf, Vec<u8>)> {
    let identity = stoffel_mpc_coordinator_shared::self_signed_certs::client_cert();
    let cert_der = identity.cert.der().to_vec();
    let cert_path = dir.join(format!("open-client{slot}.cert.der"));
    let key_path = dir.join(format!("open-client{slot}.key.der"));
    let write = |path: &std::path::Path, bytes: &[u8]| {
        std::fs::write(path, bytes).map_err(|error| {
            StandingRunError::Program(format!("write {}: {error}", path.display()))
        })
    };
    write(&cert_path, &cert_der)?;
    write(&key_path, &identity.signing_key.serialize_der())?;
    Ok((cert_path, key_path, cert_der))
}

async fn drive_clients(
    info: &StandingMeshInfo,
    program: &StandingProgram,
    execution_id: ExecutionId,
    clients: Vec<LocalClientIdentity>,
    deadline: Instant,
    timeouts: StandingRunTimeouts,
) -> StandingRunResult<Vec<ClientOutputRecord>> {
    let context = LocalClientRunContext {
        execution_id,
        node_rpc_addrs: info.node_rpc.clone(),
        coord_port: info.coordinator.port(),
        parties: info.parties,
        threshold: info.threshold,
        deadline,
        timeout: timeouts.execution,
    };
    let mut tasks = JoinSet::new();
    for client in clients {
        // An open client is in no node's certificate allowlist, so it cannot
        // open a node route; its outputs come through the coordinator.
        let output_only =
            client.input.values.is_empty() && client.output_count > 0 && !client.associate_slot;
        if client.input.values.is_empty() && client.output_count == 0 {
            continue;
        }
        let backend = program.backend;
        let curve = program.curve;
        let context = context.clone();
        let mesh = info.node_mesh.clone();
        tasks.spawn(async move {
            let cert_der = client.cert_der.clone();
            let key_path = client.key_path.clone();
            let run = async move {
                match backend {
                    MpcBackendKind::HoneyBadger => {
                        run_honeybadger_offchain_client(client, context).await
                    }
                    MpcBackendKind::Avss => {
                        run_avss_offchain_client_for_curve(curve, client, context).await
                    }
                }
            };
            if !output_only {
                return run.await;
            }
            // Standing nodes hold an execution until each output-only client
            // has opened its route to them. Open it while the client is
            // already waiting for its outputs, as stoffel-run's client does: a
            // fast program could otherwise finish and be retired before the
            // client asks. The route stays open until the client is done.
            let (route, result) = tokio::join!(
                open_output_route(execution_id, &mesh, &cert_der, &key_path),
                run
            );
            route?;
            result
        });
    }

    let mut outputs = Vec::new();
    loop {
        let next = tokio::time::timeout_at(deadline, tasks.join_next()).await;
        let Ok(next) = next else {
            tasks.abort_all();
            return Err(StandingRunError::Timeout {
                execution_id,
                timeout: timeouts.execution,
            });
        };
        let Some(joined) = next else { break };
        let result = joined.unwrap_or_else(|error| {
            Err(LocalCoordinatorRunnerError::ParticipantFailure {
                participant: "client task".to_owned(),
                phase: "task supervision",
                error: error.to_string(),
            })
        });
        match result {
            Ok(Some(output)) => outputs.push(output),
            Ok(None) => {}
            Err(source) => {
                tasks.abort_all();
                return Err(StandingRunError::Client {
                    execution_id,
                    source,
                });
            }
        }
    }
    outputs.sort_by_key(|output| output.client_slot);
    Ok(outputs)
}

/// Open an authenticated connection to every party and announce this client
/// on it for `execution_id`. The connections must stay open until the client
/// has its outputs.
async fn open_output_route(
    execution_id: ExecutionId,
    mesh: &[SocketAddr],
    cert_der: &[u8],
    key_path: &std::path::Path,
) -> Result<QuicNetworkManager, LocalCoordinatorRunnerError> {
    let route_error = |error: String| LocalCoordinatorRunnerError::ParticipantFailure {
        participant: "output client".to_owned(),
        phase: "execution route",
        error,
    };
    let key_der = std::fs::read(key_path)?;
    let mut network = QuicNetworkManager::new();
    network
        .set_local_certificate_der(cert_der.to_vec(), key_der)
        .map_err(|error| route_error(error.to_string()))?;
    let hello = encode_execution_frame(
        execution_id,
        ExecutionMessageKind::Control,
        EXECUTION_CLIENT_ROUTE_HELLO_V1,
    )
    .map_err(|error| route_error(error.to_string()))?;

    let mut connections = Vec::with_capacity(mesh.len());
    for &address in mesh {
        let mut attempt = 0;
        let connection = loop {
            attempt += 1;
            match network.connect_as_client(address).await {
                Ok(connection) => break connection,
                Err(error) if attempt >= ROUTE_ATTEMPTS => {
                    return Err(route_error(format!("connect to {address}: {error}")))
                }
                Err(_) => tokio::time::sleep(ROUTE_RETRY_DELAY).await,
            }
        };
        connections.push(connection);
    }
    // The hello is a control frame that a node may not be ready to route yet;
    // repeating it is harmless and covers that window.
    for _ in 0..3 {
        for connection in &connections {
            connection
                .send(&hello)
                .await
                .map_err(|error| route_error(error.to_string()))?;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(network)
}
