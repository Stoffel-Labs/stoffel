//! Run one execution on a running standing mesh: admit it, drive every client
//! slot of the program, and return what the clients received.
//!
//! The clients are the same off-chain clients [`crate::node::LocalCoordinatorRunner`]
//! drives, so a program behaves the same under `--local` and on a mesh.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use stoffel_mpc_coordinator_off_chain::ExecutionRequest;
use stoffel_mpc_coordinator_shared::{
    self_signed_certs, AdmissionPolicy, AdmissionPolicyKind, ClientIndex, ClientSlotSpec,
    ClientSlotTable, ExecutionDeadlines, PreRegisteredClient, SpkiDer, UnixSeconds,
};
use stoffel_vm::net::session::ExecutionId;
use stoffel_vm::net::MpcBackendKind;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::node::execution_stream::{StandingProgram, StandingProgramCatalog};
use crate::node::local_runner::{
    run_avss_offchain_client_for_curve, run_honeybadger_offchain_client, LocalClientIdentity,
    LocalClientRunContext,
};
use crate::node::{
    ClientOutputRecord, LocalClientInput, LocalCoordinatorRunnerError, StandingAdmitError,
    StandingMeshInfo,
};

const RESULT_POLL_INTERVAL: Duration = Duration::from_millis(50);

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
        source: Box<LocalCoordinatorRunnerError>,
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
    /// For the coordinator to accept (or abort) the execution.
    pub admission: Duration,
    /// From admission until every client has its outputs and every party its result.
    pub execution: Duration,
}

impl Default for StandingRunTimeouts {
    fn default() -> Self {
        Self {
            admission: Duration::from_secs(30),
            execution: Duration::from_secs(180),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StandingRunOutput {
    pub execution_id: ExecutionId,
    /// The VM's return value as every party printed it, in the same form as
    /// [`crate::node::LocalCoordinatorRunOutput::consistent_returned_values`].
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
    /// [`crate::node::LocalCoordinatorRunnerBuilder::client_inputs`].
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
    run_on_standing_mesh_with_admission(info, request, AdmissionPolicyKind::PreRegistered).await
}

/// [`run_on_standing_mesh`] under a chosen admission policy. Under
/// [`AdmissionPolicyKind::Open`] no client is named: each gets a fresh identity
/// the mesh has never seen and binds its slot with the coordinator itself. The
/// mesh must allow it ([`crate::node::StandingMeshConfig::allow_open_admission`]).
pub async fn run_on_standing_mesh_with_admission(
    info: &StandingMeshInfo,
    request: StandingRunRequest,
    admission: AdmissionPolicyKind,
) -> StandingRunResult<StandingRunOutput> {
    // The clients open TLS connections; a process that has not chosen a
    // provider yet would panic there.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let program = load_program(info, request.program_id)?;
    // The identities of open clients live here until every client is done.
    let fresh_identities = match admission {
        AdmissionPolicyKind::Open => Some(tempfile::tempdir().map_err(|error| {
            StandingRunError::Program(format!("create client identity directory: {error}"))
        })?),
        AdmissionPolicyKind::PreRegistered => None,
    };
    let clients = plan_clients(
        info,
        &program,
        &request,
        fresh_identities.as_ref().map(|directory| directory.path()),
    )?;
    let execution = ExecutionRequest {
        direct_inputs: None,
        storage: None,
        optional_clients: None,
        program_hash: request.program_id,
        entry: request.entry.clone(),
        client_slots: client_slot_table(&clients)?,
        admission: match admission {
            AdmissionPolicyKind::Open => AdmissionPolicy::Open,
            AdmissionPolicyKind::PreRegistered => AdmissionPolicy::PreRegistered {
                clients: clients
                    .iter()
                    .map(|client| {
                        Ok(PreRegisteredClient {
                            pool: Default::default(),
                            identity: SpkiDer::from_certificate_der(&client.cert_der)
                                .map_err(|error| {
                                    StandingRunError::Program(format!(
                                        "{}: {error}",
                                        client.cert_path.display()
                                    ))
                                })?
                                .client_identity(),
                            client_slot: ClientIndex(client.client_slot as u32),
                        })
                    })
                    .collect::<StandingRunResult<Vec<_>>>()?,
            },
        },
        // Clients that never show up must not hold an open execution forever.
        deadlines: fresh_identities.is_some().then(|| {
            let deadline = UnixSeconds(
                UnixSeconds::now()
                    .0
                    .saturating_add(request.timeouts.execution.as_secs().max(1)),
            );
            ExecutionDeadlines {
                association: deadline,
                input: deadline,
            }
        }),
    };

    let admitter = info.admitter();
    let coord_spki = admitter.coordinator_spki()?;
    let (execution_id, node_roster) = admitter
        .admit(execution, request.timeouts.admission)
        .await?;
    eprintln!("[stoffel] admitted execution {execution_id}");

    let context = LocalClientRunContext {
        execution_id,
        node_rpc_addrs: info.node_rpc.clone(),
        coord_port: info.coordinator.port(),
        coord_spki,
        node_roster,
        deadline: Instant::now() + request.timeouts.execution,
        timeout: request.timeouts.execution,
    };
    // The clients and the parties' results are awaited together, so that a party that fails
    // ends the run at once instead of leaving the clients to time out.
    let result = tokio::try_join!(
        drive_clients(&program, clients, context.clone()),
        collect_returned_value(info, &context),
    );
    match result {
        Ok((client_outputs, returned_value)) => Ok(StandingRunOutput {
            execution_id,
            returned_value,
            client_outputs,
        }),
        Err(error) => {
            let _ = admitter
                .cancel(execution_id, request.timeouts.admission)
                .await;
            Err(error)
        }
    }
}

/// The program's client slots as the coordinator registers them. Slots must be `0..k`.
fn client_slot_table(clients: &[LocalClientIdentity]) -> StandingRunResult<ClientSlotTable> {
    let mut slots = Vec::with_capacity(clients.len());
    for (position, client) in clients.iter().enumerate() {
        if client.client_slot != position as u64 {
            return Err(StandingRunError::Program(format!(
                "the program's client slots must be 0..{}; slot {position} is missing",
                clients.len()
            )));
        }
        if client.input.values.is_empty() && client.output_count == 0 {
            return Err(StandingRunError::Inputs(format!(
                "the program does not say how many outputs client slot {position} receives; set \
                 it with --client-output-count {position}=<count>"
            )));
        }
        slots.push(ClientSlotSpec {
            input_count: client.input.values.len() as u64,
            output_count: client.output_count,
        });
    }
    Ok(ClientSlotTable::new(slots))
}

/// Wait for the VM return every party records for the execution, require them to agree, and
/// remove the records. Fails as soon as any party records an error instead.
async fn collect_returned_value(
    info: &StandingMeshInfo,
    context: &LocalClientRunContext,
) -> StandingRunResult<String> {
    let execution_id = context.execution_id;
    let record = |party: usize, extension: &str| {
        info.layout
            .result_dir(party)
            .join(format!("{execution_id}.{extension}"))
    };
    let returned = loop {
        let mut returned = Vec::with_capacity(info.parties);
        for party in 0..info.parties {
            if let Ok(error) = std::fs::read_to_string(record(party, "error")) {
                return Err(StandingRunError::Result {
                    execution_id,
                    detail: format!("party {party} failed: {error}"),
                });
            }
            if let Ok(value) = std::fs::read_to_string(record(party, "txt")) {
                returned.push(value);
            }
        }
        if returned.len() == info.parties {
            break returned;
        }
        if Instant::now() >= context.deadline {
            return Err(StandingRunError::Timeout {
                execution_id,
                timeout: context.timeout,
            });
        }
        tokio::time::sleep(RESULT_POLL_INTERVAL).await;
    };
    for party in 0..info.parties {
        let _ = std::fs::remove_file(record(party, "txt"));
    }
    if returned.iter().any(|value| *value != returned[0]) {
        return Err(StandingRunError::Result {
            execution_id,
            detail: format!("parties returned different values: {returned:?}"),
        });
    }
    Ok(returned.into_iter().next().unwrap_or_default())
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

/// One client per manifest slot, in slot order, which is the order the coordinator lays out
/// the slots' input index blocks in. Each uses the mesh's identity for its slot, or a new one
/// written to `fresh_identity_dir`.
fn plan_clients(
    info: &StandingMeshInfo,
    program: &StandingProgram,
    request: &StandingRunRequest,
    fresh_identity_dir: Option<&Path>,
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
        let (cert_path, key_path) = match fresh_identity_dir {
            Some(directory) => write_fresh_client_identity(directory, slot)?,
            None => (
                info.layout.client_cert_path(slot),
                info.layout.client_key_path(slot),
            ),
        };
        let cert_der = std::fs::read(&cert_path).map_err(|error| {
            StandingRunError::Program(format!("read {}: {error}", cert_path.display()))
        })?;
        clients.push(LocalClientIdentity {
            input,
            key_path,
            cert_path,
            cert_der,
            // An output-only client is admitted without an input range.
            reserved_index_start: if schema.inputs.is_empty() {
                0
            } else {
                next_input_index
            },
            client_slot: slot,
            output_count,
        });
        next_input_index += schema.inputs.len() as u64;
    }
    Ok(clients)
}

/// A new self-signed client identity for `slot`: its certificate and key files.
fn write_fresh_client_identity(
    directory: &Path,
    slot: u64,
) -> StandingRunResult<(PathBuf, PathBuf)> {
    let identity = self_signed_certs::client_cert();
    let cert_path = directory.join(format!("client{slot}.crt"));
    let key_path = directory.join(format!("client{slot}.der"));
    let write = |path: &Path, bytes: &[u8]| {
        std::fs::write(path, bytes).map_err(|error| {
            StandingRunError::Program(format!("write {}: {error}", path.display()))
        })
    };
    write(&cert_path, identity.cert.der())?;
    write(&key_path, &identity.signing_key.serialize_der())?;
    Ok((cert_path, key_path))
}

async fn drive_clients(
    program: &StandingProgram,
    clients: Vec<LocalClientIdentity>,
    context: LocalClientRunContext,
) -> StandingRunResult<Vec<ClientOutputRecord>> {
    let execution_id = context.execution_id;
    let mut tasks = JoinSet::new();
    for client in clients {
        let backend = program.backend;
        let curve = program.curve;
        let context = context.clone();
        tasks.spawn(async move {
            match backend {
                MpcBackendKind::HoneyBadger => {
                    run_honeybadger_offchain_client(client, context).await
                }
                MpcBackendKind::Avss => {
                    run_avss_offchain_client_for_curve(curve, client, context).await
                }
            }
        });
    }

    let mut outputs = Vec::new();
    loop {
        let next = tokio::time::timeout_at(context.deadline, tasks.join_next()).await;
        let Ok(next) = next else {
            tasks.abort_all();
            return Err(StandingRunError::Timeout {
                execution_id,
                timeout: context.timeout,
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
                    source: Box::new(source),
                });
            }
        }
    }
    outputs.sort_by_key(|output| output.client_slot);
    Ok(outputs)
}
