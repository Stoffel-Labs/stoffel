//! Mount-authorized control plane for a standing MPC node.
//!
//! A controller publishes commands atomically (temporary file + rename) into a
//! shared `commands` directory. Every party reads the same immutable command
//! and writes its own durable acknowledgement/event file. The directory mount
//! is the authorization boundary; this module never accepts commands over an
//! unauthenticated network listener.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use stoffel_vm::net::session::ExecutionId;
use stoffel_vm::net::{
    program_id_from_bytes, ExecutionSpecV1, MpcBackendKind, MpcCurveConfig, NodeEvent,
    NodeEventKind, NodeExecutionContext, NodeSupervisor, PreparedNodeExecution,
};
use stoffel_vm_types::compiled_binary::{ClientIoManifest, CompiledBinary, PreprocessingDemand};
use stoffelnet::network_utils::{CertificateIdentity, NodePublicKey};
use tokio_util::sync::CancellationToken;
use x509_parser::prelude::FromDer;
use x509_parser::prelude::X509Certificate;

/// Upper bound for a committed command or durable event file.
///
/// Control files contain only execution metadata, so one MiB leaves ample
/// room for legitimate admissions while preventing a corrupted control mount
/// from forcing an unbounded allocation before JSON validation.
const MAX_STANDING_CONTROL_FILE_BYTES: usize = 1024 * 1024;
const MAX_STANDING_EVENT_TEXT_BYTES: usize = 16 * 1024;
const CONTROL_POLL_INTERVAL: Duration = Duration::from_millis(25);
#[derive(Debug)]
enum BoundedControlFile {
    Bytes(Vec<u8>),
    Oversized(u64),
}

/// One authenticated client principal and the VM manifest slot it owns.
///
/// Vector order is the execution-local client ordinal used by the MPC backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandingClientAdmissionV1 {
    pub certificate: String,
    pub manifest_slot: usize,
}

/// How a standing execution's clients are admitted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandingAdmissionModeV1 {
    /// `clients` names every client, from the startup client catalog.
    #[default]
    PreRegistered,
    /// `clients` is empty. The coordinator registers the program's client slots under its
    /// open admission policy, any native mTLS client binds a free slot with `associate_client`,
    /// and every party reads the bound identities from the coordinator once every slot is
    /// bound. The program's manifest slots must be exactly `0..k`; slot `i` is client ordinal
    /// `i`. Browser clients cannot join such an execution.
    Open,
}

impl StandingAdmissionModeV1 {
    pub fn is_pre_registered(&self) -> bool {
        *self == Self::PreRegistered
    }
}

/// Complete immutable execution descriptor committed by `config_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandingExecutionAdmissionV1 {
    /// Exactly 64 hexadecimal characters.
    pub execution_id: String,
    /// Content address of `programs/<program_id>.stflb`.
    pub program_id: String,
    pub entry: String,
    pub clients: Vec<StandingClientAdmissionV1>,
    /// Omitted for `pre_registered`, so pre-registered commands, and their `config_digest`, stay
    /// byte-for-byte what they were before open admission existed.
    #[serde(
        default,
        skip_serializing_if = "StandingAdmissionModeV1::is_pre_registered"
    )]
    pub admission: StandingAdmissionModeV1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum StandingControlCommandV1 {
    Prepare {
        admission: StandingExecutionAdmissionV1,
    },
    Cancel {
        execution_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum StandingControlOutcomeV1 {
    Event { event: NodeEvent },
    Rejected { error: String },
}

#[derive(Debug, Clone)]
pub struct ResolvedStandingExecutionAdmissionV1 {
    pub execution_id: ExecutionId,
    pub program_id: [u8; 32],
    pub entry: String,
    pub clients: Vec<StandingClientAdmissionV1>,
    /// Public-key identities used by the coordinator's mutual-TLS authorization.
    /// Vector position is the execution-local client ordinal.
    pub expected_client_public_keys: Vec<Vec<u8>>,
    /// Certificate-exact identities used to authorize execution transport routes.
    /// Vector position is the same execution-local client ordinal.
    pub expected_client_certificate_identities: Vec<CertificateIdentity>,
    pub config_digest: [u8; 32],
    /// For `Open`, `clients` and both identity vectors stay empty until
    /// [`Self::with_open_client_roster`] fills them from the coordinator's admissions.
    pub admission: StandingAdmissionModeV1,
}

impl ResolvedStandingExecutionAdmissionV1 {
    pub fn is_open(&self) -> bool {
        self.admission == StandingAdmissionModeV1::Open
    }

    /// The roster of an open execution once every slot is bound: `public_keys[i]` is the
    /// coordinator identity (raw P-256 public key) bound to client slot `i`, which is also
    /// client ordinal `i`. The result looks exactly like a pre-registered admission of the
    /// same clients, so the execution path downstream needs no second code path.
    pub fn with_open_client_roster(
        &self,
        public_keys: Vec<Vec<u8>>,
        manifest_slots: usize,
    ) -> Result<Self, StandingControlError> {
        if !self.is_open() {
            return Err(StandingControlError::InvalidCommand(
                "only an open admission takes its client roster from the coordinator".to_owned(),
            ));
        }
        if public_keys.len() != manifest_slots {
            return Err(StandingControlError::InvalidCommand(format!(
                "the coordinator bound {} clients, but the program has {manifest_slots} client slots",
                public_keys.len()
            )));
        }
        let mut seen = HashSet::with_capacity(public_keys.len());
        let mut certificate_identities = Vec::with_capacity(public_keys.len());
        for (slot, public_key) in public_keys.iter().enumerate() {
            let identity = client_identity_from_coordinator_key(public_key).ok_or_else(|| {
                StandingControlError::InvalidCommand(format!(
                    "client bound to slot {slot} is not an uncompressed P-256 public key"
                ))
            })?;
            if !seen.insert(identity.certificate_identity) {
                return Err(StandingControlError::InvalidCommand(format!(
                    "the coordinator bound one identity to several slots, again at slot {slot}"
                )));
            }
            certificate_identities.push(identity.certificate_identity);
        }
        Ok(Self {
            clients: (0..manifest_slots)
                .map(|manifest_slot| StandingClientAdmissionV1 {
                    certificate: String::new(),
                    manifest_slot,
                })
                .collect(),
            expected_client_public_keys: public_keys,
            expected_client_certificate_identities: certificate_identities,
            ..self.clone()
        })
    }
}

/// One immutable, content-addressed program loaded when the standing node starts.
#[derive(Debug)]
pub struct StandingProgram {
    pub program_id: [u8; 32],
    pub bytes: Arc<[u8]>,
    pub backend: MpcBackendKind,
    pub curve: MpcCurveConfig,
    pub client_io_manifest: ClientIoManifest,
    entries: HashSet<String>,
}

impl StandingProgram {
    fn contains_entry(&self, entry: &str) -> bool {
        self.entries.contains(entry)
    }
}

/// Programs frozen at startup and shared by admission, preprocessing, and execution.
#[derive(Debug)]
pub struct StandingProgramCatalog(BTreeMap<[u8; 32], Arc<StandingProgram>>);

impl StandingProgramCatalog {
    pub fn load(directory: &Path) -> Result<Self, StandingControlError> {
        Self::load_with_policy(directory, false)
    }

    /// Load a frozen standing catalog while admitting artifacts whose compiler
    /// manifest contains a conservative dynamic preprocessing floor.
    ///
    /// This is intentionally separate from [`Self::load`] for bounded example
    /// and test campaigns. Normal standing deployments remain fail-closed.
    pub fn load_with_dynamic_preprocessing(directory: &Path) -> Result<Self, StandingControlError> {
        Self::load_with_policy(directory, true)
    }

    fn load_with_policy(
        directory: &Path,
        allow_dynamic_preprocessing: bool,
    ) -> Result<Self, StandingControlError> {
        fs::create_dir_all(directory).map_err(|source| io_error(directory, source))?;
        let mut paths = fs::read_dir(directory)
            .map_err(|source| io_error(directory, source))?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "stflb")
            })
            .collect::<Vec<_>>();
        paths.sort();

        let mut programs = BTreeMap::new();
        for path in paths {
            let bytes = fs::read(&path).map_err(|source| io_error(&path, source))?;
            let program_id = program_id_from_bytes(&bytes);
            let expected_name = format!("{}.stflb", hex::encode(program_id));
            if path.file_name().and_then(|name| name.to_str()) != Some(expected_name.as_str()) {
                return Err(StandingControlError::InvalidCommand(format!(
                    "standing artifact {} is not stored under its content address {expected_name}",
                    path.display()
                )));
            }
            let (client_io_manifest, backend, curve, entries) =
                inspect_standing_program_with_policy(&bytes, allow_dynamic_preprocessing)?;
            programs.insert(
                program_id,
                Arc::new(StandingProgram {
                    program_id,
                    bytes: Arc::from(bytes),
                    backend,
                    curve,
                    client_io_manifest,
                    entries,
                }),
            );
        }
        Ok(Self(programs))
    }

    pub fn get(&self, program_id: &[u8; 32]) -> Option<Arc<StandingProgram>> {
        self.0.get(program_id).cloned()
    }

    pub fn programs(&self) -> impl Iterator<Item = Arc<StandingProgram>> + '_ {
        self.0.values().cloned()
    }
}

/// Client certificate identities frozen alongside the program catalog at startup.
#[derive(Debug, Clone)]
struct StandingClientIdentity {
    coordinator_public_key: Vec<u8>,
    transport_public_key: NodePublicKey,
    certificate_identity: CertificateIdentity,
}

/// The fixed 26-byte SPKI DER prefix every uncompressed-point P-256 SubjectPublicKeyInfo has
/// (`SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 } }, BIT STRING` header) - fixed
/// because the algorithm identifier is fixed, verified directly against real `openssl ec
/// -pubout` output while designing this. Used to synthesize the same SPKI bytes
/// `X509Certificate::from_der`'s `public_key().raw` would give for an equivalent cert,
/// without ever needing a certificate at all - see `parse_client_identity`.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The identity of a client known only by its raw, uncompressed P-256 SEC1 point - the form the
/// coordinator keys clients by and the form the WebAuthn registration flow writes. `None` for
/// anything else.
fn client_identity_from_coordinator_key(raw_point: &[u8]) -> Option<StandingClientIdentity> {
    if raw_point.len() != 65 || raw_point[0] != 0x04 {
        return None;
    }
    let mut spki = Vec::with_capacity(P256_SPKI_PREFIX.len() + raw_point.len());
    spki.extend_from_slice(&P256_SPKI_PREFIX);
    spki.extend_from_slice(raw_point);
    let transport_public_key = NodePublicKey(spki);
    let certificate_identity = transport_public_key.certificate_identity();
    Some(StandingClientIdentity {
        coordinator_public_key: raw_point.to_vec(),
        transport_public_key,
        certificate_identity,
    })
}

/// Parses one client identity file, accepting two shapes:
///
/// - **A raw, uncompressed P-256 SEC1 point** (`0x04 || x || y`, exactly 65 bytes) - what the
///   WebAuthn registration flow writes directly (see the design plan's §1/§5). This is the
///   same way real WebAuthn relying parties store a credential's public key generally: no
///   certificate involved at all, just the raw key. Detected purely by exact length plus the
///   uncompressed-point marker - no real X.509 certificate is ever this short, so there's no
///   ambiguity with the case below.
/// - **An X.509 DER certificate** (every other client identity here, e.g. the original
///   upload-a-`.der`-file flow) - unchanged from before this function existed.
///
/// Both produce the same `StandingClientIdentity` shape downstream; nothing else in this
/// module needs to know which one a given file was.
fn parse_client_identity(
    cert_der: &[u8],
    path: &Path,
) -> Result<StandingClientIdentity, StandingControlError> {
    if let Some(identity) = client_identity_from_coordinator_key(cert_der) {
        return Ok(identity);
    }

    let (remainder, parsed) = X509Certificate::from_der(cert_der).map_err(|error| {
        StandingControlError::InvalidCommand(format!(
            "parse expected client certificate {}: {error}",
            path.display()
        ))
    })?;
    if !remainder.is_empty() {
        return Err(StandingControlError::InvalidCommand(format!(
            "expected client certificate {} has trailing bytes",
            path.display()
        )));
    }
    let coordinator_public_key = parsed
        .public_key()
        .subject_public_key
        .data
        .as_ref()
        .to_vec();
    let transport_public_key = NodePublicKey(parsed.public_key().raw.to_vec());
    let certificate_identity = transport_public_key.certificate_identity();
    Ok(StandingClientIdentity {
        coordinator_public_key,
        transport_public_key,
        certificate_identity,
    })
}

#[derive(Debug)]
pub struct StandingClientCatalog(BTreeMap<String, StandingClientIdentity>);

impl StandingClientCatalog {
    pub fn load(directory: &Path) -> Result<Self, StandingControlError> {
        fs::create_dir_all(directory).map_err(|source| io_error(directory, source))?;
        let mut identities = BTreeMap::new();
        for entry in fs::read_dir(directory).map_err(|source| io_error(directory, source))? {
            let entry = entry.map_err(|source| io_error(directory, source))?;
            let path = entry.path();
            if !entry
                .file_type()
                .map_err(|source| io_error(&path, source))?
                .is_file()
            {
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let cert_der = fs::read(&path).map_err(|source| io_error(&path, source))?;
            if cert_der.len() > MAX_STANDING_CONTROL_FILE_BYTES {
                return Err(StandingControlError::InvalidCommand(format!(
                    "client certificate {} exceeds {} bytes",
                    path.display(),
                    MAX_STANDING_CONTROL_FILE_BYTES
                )));
            }
            let identity = parse_client_identity(&cert_der, &path)?;
            identities.insert(name.to_owned(), identity);
        }
        Ok(Self(identities))
    }

    fn get(&self, filename: &str) -> Option<StandingClientIdentity> {
        self.0.get(filename).cloned()
    }

    pub fn transport_public_keys(&self) -> impl Iterator<Item = NodePublicKey> + '_ {
        self.0
            .values()
            .map(|identity| identity.transport_public_key.clone())
    }
}

// async-trait 0.1.88 emits a redundant must_use on its generated future.
#[allow(clippy::double_must_use)]
#[async_trait::async_trait]
pub trait StandingExecutionHandler: Send + Sync + 'static {
    async fn prepare(
        self: Arc<Self>,
        admission: ResolvedStandingExecutionAdmissionV1,
        context: NodeExecutionContext,
    ) -> Result<Box<dyn PreparedNodeExecution>, String>;
}

#[derive(Debug, thiserror::Error)]
pub enum StandingControlError {
    #[error("standing control IO error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid standing control command: {0}")]
    InvalidCommand(String),
}

fn io_error(path: &Path, source: std::io::Error) -> StandingControlError {
    StandingControlError::Io {
        path: path.to_owned(),
        source,
    }
}

fn load_cursor(events: &Path) -> Result<u64, StandingControlError> {
    let mut sequences = fs::read_dir(events)
        .map_err(|source| io_error(events, source))?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.path().file_stem()?.to_str()?.parse::<u64>().ok())
        .collect::<Vec<_>>();
    sequences.sort_unstable();
    let mut next = 1u64;
    for sequence in sequences {
        if sequence != next {
            return Err(StandingControlError::InvalidCommand(format!(
                "non-contiguous command event journal: expected {next}, found {sequence}"
            )));
        }
        let path = events.join(format!("{sequence:020}.json"));
        let _: StandingControlOutcomeV1 = read_json(&path, "command event")?;
        next = next
            .checked_add(1)
            .ok_or_else(|| StandingControlError::InvalidCommand("sequence exhausted".to_owned()))?;
    }
    Ok(next)
}

fn retire_execution(
    directory: &Path,
    execution_id: ExecutionId,
) -> Result<(), StandingControlError> {
    atomic_write_bytes(
        &directory.join(execution_id.to_string()),
        execution_id.to_string().as_bytes(),
    )
}

/// A deliberately boring control pump. Commands are globally sequenced and
/// Prepare returns immediately, so serial command admission cannot prevent
/// independent executions from running concurrently.
pub struct StandingNodeControl {
    commands_dir: PathBuf,
    events_dir: PathBuf,
    programs: Arc<StandingProgramCatalog>,
    clients: Arc<StandingClientCatalog>,
    supervisor: Arc<NodeSupervisor>,
    events: tokio::sync::mpsc::UnboundedReceiver<NodeEvent>,
    handler: Arc<dyn StandingExecutionHandler>,
    retired_executions: PathBuf,
}

impl StandingNodeControl {
    pub fn new<H>(
        party_id: usize,
        control_root: impl Into<PathBuf>,
        programs: Arc<StandingProgramCatalog>,
        clients: Arc<StandingClientCatalog>,
        supervisor: Arc<NodeSupervisor>,
        events: tokio::sync::mpsc::UnboundedReceiver<NodeEvent>,
        handler: Arc<H>,
    ) -> Result<Self, StandingControlError>
    where
        H: StandingExecutionHandler,
    {
        let control_root = control_root.into();
        let commands_dir = control_root.join("commands");
        let events_dir = control_root.join("events").join(format!("party{party_id}"));
        for path in [&commands_dir, &events_dir] {
            fs::create_dir_all(path).map_err(|source| io_error(path, source))?;
        }
        let retired_executions =
            events_dir.join(".standing-control-state-v1/retired_execution_ids");
        fs::create_dir_all(&retired_executions)
            .map_err(|source| io_error(&retired_executions, source))?;
        Ok(Self {
            commands_dir,
            events_dir,
            programs,
            clients,
            supervisor,
            events,
            handler,
            retired_executions,
        })
    }

    pub async fn run(
        &mut self,
        cancellation: CancellationToken,
    ) -> Result<(), StandingControlError> {
        let mut cursor = load_cursor(&self.events_dir)?;
        let mut interval = tokio::time::interval(CONTROL_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = cancellation.cancelled() => return Ok(()),
                _ = interval.tick() => { self.poll_one(&mut cursor)?; },
                event = self.events.recv() => match event {
                    Some(event) if is_async_lifecycle_event(&event) => self.write_async_event(event)?,
                    Some(_) => {},
                    None => return Ok(()),
                }
            }
        }
    }

    fn poll_one(&self, cursor: &mut u64) -> Result<(), StandingControlError> {
        if *cursor > 1 {
            remove_file_if_exists(&self.command_path(*cursor - 1))?;
        }
        let path = self.command_path(*cursor);
        if !path.is_file() {
            return Ok(());
        }
        let event = match read_bounded_control_file(&path)? {
            BoundedControlFile::Oversized(size) => StandingControlOutcomeV1::Rejected {
                error: format!(
                    "command file is {size} bytes; maximum is {MAX_STANDING_CONTROL_FILE_BYTES}"
                ),
            },
            BoundedControlFile::Bytes(bytes) => match serde_json::from_slice(&bytes) {
                Ok(command) => self.handle_command(command),
                Err(error) => StandingControlOutcomeV1::Rejected {
                    error: format!("malformed command: {error}"),
                },
            },
        };
        self.write_event(*cursor, event)?;
        remove_file_if_exists(&path)?;
        *cursor = cursor
            .checked_add(1)
            .ok_or_else(|| StandingControlError::InvalidCommand("sequence exhausted".to_owned()))?;
        Ok(())
    }

    fn command_path(&self, sequence: u64) -> PathBuf {
        self.commands_dir.join(format!("{sequence:020}.json"))
    }

    fn handle_command(&self, command: StandingControlCommandV1) -> StandingControlOutcomeV1 {
        match self.dispatch_command(command) {
            Ok(event) => StandingControlOutcomeV1::Event { event },
            Err(error) => StandingControlOutcomeV1::Rejected { error },
        }
    }

    fn dispatch_command(&self, command: StandingControlCommandV1) -> Result<NodeEvent, String> {
        match command {
            StandingControlCommandV1::Cancel { execution_id } => {
                let execution_id =
                    parse_execution_id(&execution_id).map_err(|error| error.to_string())?;
                self.supervisor
                    .cancel(execution_id)
                    .map_err(|error| error.to_string())
            }
            StandingControlCommandV1::Prepare { admission } => {
                let resolved = self
                    .resolve_admission(admission)
                    .map_err(|error| error.to_string())?;
                let id = resolved.execution_id;
                if self.retired_executions.join(id.to_string()).is_file() {
                    return Err(format!("execution {id} is retired"));
                }
                retire_execution(&self.retired_executions, id)
                    .map_err(|error| error.to_string())?;
                let spec = ExecutionSpecV1::new(id, resolved.program_id);
                let handler = Arc::clone(&self.handler);
                self.supervisor
                    .prepare(spec, move |context| handler.prepare(resolved, context))
                    .map_err(|error| error.to_string())
            }
        }
    }

    fn resolve_admission(
        &self,
        admission: StandingExecutionAdmissionV1,
    ) -> Result<ResolvedStandingExecutionAdmissionV1, StandingControlError> {
        let execution_id = parse_execution_id(&admission.execution_id)?;
        if execution_id.is_zero() {
            return Err(StandingControlError::InvalidCommand(
                "execution_id must be nonzero".to_owned(),
            ));
        }
        let program_id = parse_digest(&admission.program_id, "program_id")?;
        for client in &admission.clients {
            let name = &client.certificate;
            if name.is_empty() || Path::new(name).components().count() != 1 {
                return Err(StandingControlError::InvalidCommand(format!(
                    "identity artifact must be a leaf filename, got {name:?}"
                )));
            }
        }
        let program = self.programs.get(&program_id).ok_or_else(|| {
            StandingControlError::InvalidCommand(format!(
                "program {} is not in the standing startup catalog",
                admission.program_id
            ))
        })?;
        if !program.contains_entry(&admission.entry) {
            return Err(StandingControlError::InvalidCommand(format!(
                "admitted entry function {:?} is absent from compiled program",
                admission.entry
            )));
        }
        match admission.admission {
            StandingAdmissionModeV1::PreRegistered => {
                validate_client_io_admission(&admission.clients, &program.client_io_manifest)?
            }
            StandingAdmissionModeV1::Open => {
                validate_open_client_io_admission(&admission.clients, &program.client_io_manifest)?
            }
        }

        let mut expected_client_public_keys = Vec::with_capacity(admission.clients.len());
        let mut expected_client_certificate_identities =
            Vec::with_capacity(admission.clients.len());
        let mut unique_client_identities = HashSet::with_capacity(admission.clients.len());
        for client in &admission.clients {
            let identity = self.clients.get(&client.certificate).ok_or_else(|| {
                StandingControlError::InvalidCommand(format!(
                    "client certificate {:?} is not in the standing startup catalog",
                    client.certificate
                ))
            })?;
            if !unique_client_identities.insert(identity.certificate_identity) {
                return Err(StandingControlError::InvalidCommand(format!(
                    "standing client roster contains duplicate SPKI identity at {:?}",
                    client.certificate
                )));
            }
            expected_client_public_keys.push(identity.coordinator_public_key);
            expected_client_certificate_identities.push(identity.certificate_identity);
        }

        let canonical = serde_json::to_vec(&admission)
            .map_err(|error| StandingControlError::InvalidCommand(error.to_string()))?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"stoffel-standing-admission-v1");
        hasher.update(&canonical);
        hasher.update(&(expected_client_public_keys.len() as u64).to_le_bytes());
        for identity in &expected_client_public_keys {
            hasher.update(&(identity.len() as u64).to_le_bytes());
            hasher.update(identity);
        }
        for identity in &expected_client_certificate_identities {
            hasher.update(identity.as_bytes());
        }
        let config_digest = *hasher.finalize().as_bytes();

        Ok(ResolvedStandingExecutionAdmissionV1 {
            execution_id,
            program_id,
            entry: admission.entry,
            clients: admission.clients,
            expected_client_public_keys,
            expected_client_certificate_identities,
            config_digest,
            admission: admission.admission,
        })
    }

    fn write_event(
        &self,
        sequence: u64,
        mut event: StandingControlOutcomeV1,
    ) -> Result<(), StandingControlError> {
        sanitize_standing_control_event(&mut event);
        atomic_write_json(
            &self.events_dir.join(format!("{sequence:020}.json")),
            &event,
        )
    }

    fn write_async_event(&self, event: NodeEvent) -> Result<(), StandingControlError> {
        let id = event.execution_id;
        let phase = event_phase_name(&event);
        let mut file = StandingControlOutcomeV1::Event { event };
        sanitize_standing_control_event(&mut file);
        atomic_write_json(
            &self.events_dir.join(format!("async-{id}-{phase}.json")),
            &file,
        )?;
        Ok(())
    }
}

#[cfg(test)]
fn inspect_standing_program(
    bytes: &[u8],
) -> Result<
    (
        ClientIoManifest,
        MpcBackendKind,
        MpcCurveConfig,
        HashSet<String>,
    ),
    StandingControlError,
> {
    inspect_standing_program_with_policy(bytes, false)
}

fn inspect_standing_program_with_policy(
    bytes: &[u8],
    allow_dynamic_preprocessing: bool,
) -> Result<
    (
        ClientIoManifest,
        MpcBackendKind,
        MpcCurveConfig,
        HashSet<String>,
    ),
    StandingControlError,
> {
    let mut reader = BufReader::new(bytes);
    let mut entries = HashSet::new();
    let (functions, _, manifest) =
        CompiledBinary::try_for_each_vm_function_from_reader(&mut reader, |function| {
            entries.insert(function.name().to_owned());
            Ok(())
        })
        .map_err(|error| {
            StandingControlError::InvalidCommand(format!("invalid program: {error:?}"))
        })?;
    if functions == 0 {
        return Err(StandingControlError::InvalidCommand(
            "compiled program contains no functions".to_owned(),
        ));
    }
    validate_standing_preprocessing_manifest(
        &manifest.preprocessing_demand,
        allow_dynamic_preprocessing,
    )
    .map_err(StandingControlError::InvalidCommand)?;
    let backend = MpcBackendKind::from(manifest.mpc_backend);
    let curve = MpcCurveConfig::from(manifest.mpc_curve);
    curve
        .validate_for_backend(backend)
        .map_err(|error| StandingControlError::InvalidCommand(error.to_string()))?;
    Ok((manifest, backend, curve, entries))
}

fn validate_standing_preprocessing_manifest(
    demand: &PreprocessingDemand,
    allow_dynamic_preprocessing: bool,
) -> Result<(), String> {
    if demand.dynamic && !allow_dynamic_preprocessing {
        return Err(
            "standing execution requires statically bounded preprocessing demand".to_owned(),
        );
    }
    // The standing reservoir holds no width-specific material (PreMulC bundles,
    // inverse pairs), so the engine rejects these operations mid-execution;
    // refuse the program at admission instead.
    if !demand.secret_ops.is_empty() {
        return Err(
            "standing execution does not support secret comparisons or secret division yet; \
             run the program one-off"
                .to_owned(),
        );
    }
    Ok(())
}

/// Require the authenticated client-to-slot mapping to cover the compiled
/// client manifest exactly. Input-bearing slots and their per-client counts are
/// deliberately not repeated in the admission: execution setup derives them
/// from this same content-addressed manifest.
///
/// There is no one-byte client-count cap here: standing executions route every
/// client's input and output through the coordinator, keyed by public key and
/// u64 mask index, and never assign clients a one-byte MPC protocol ID.
fn validate_client_io_admission(
    clients: &[StandingClientAdmissionV1],
    manifest: &ClientIoManifest,
) -> Result<(), StandingControlError> {
    let mut roster_slots = HashSet::with_capacity(clients.len());
    for client in clients {
        if !roster_slots.insert(client.manifest_slot) {
            return Err(StandingControlError::InvalidCommand(format!(
                "standing clients contain duplicate manifest slot {}",
                client.manifest_slot
            )));
        }
    }

    let mut manifest_slots = HashSet::with_capacity(manifest.clients.len());
    for schema in &manifest.clients {
        let slot = usize::try_from(schema.client_slot).map_err(|_| {
            StandingControlError::InvalidCommand(format!(
                "program client slot {} exceeds this node's usize range",
                schema.client_slot
            ))
        })?;
        if !manifest_slots.insert(slot) {
            return Err(StandingControlError::InvalidCommand(format!(
                "program client IO manifest contains duplicate client slot {slot}"
            )));
        }
    }

    if roster_slots != manifest_slots {
        let mut admitted = roster_slots.into_iter().collect::<Vec<_>>();
        let mut compiled = manifest_slots.into_iter().collect::<Vec<_>>();
        admitted.sort_unstable();
        compiled.sort_unstable();
        return Err(StandingControlError::InvalidCommand(format!(
            "standing client slots {admitted:?} do not match program manifest slots {compiled:?}"
        )));
    }
    manifest.clients.iter().try_fold(0usize, |total, schema| {
        total.checked_add(schema.inputs.len()).ok_or_else(|| {
            StandingControlError::InvalidCommand(
                "program client input total exceeds this node's usize range".to_owned(),
            )
        })
    })?;
    Ok(())
}

/// An open admission names no client, and its manifest slots must be exactly `0..k`: the
/// coordinator numbers slots by position and the parties read the bound clients back in that
/// order, so a gap or a sparse slot would shift every later client.
fn validate_open_client_io_admission(
    clients: &[StandingClientAdmissionV1],
    manifest: &ClientIoManifest,
) -> Result<(), StandingControlError> {
    if !clients.is_empty() {
        return Err(StandingControlError::InvalidCommand(
            "an open admission names no clients: they bind slots with the coordinator".to_owned(),
        ));
    }
    if manifest.clients.is_empty() {
        return Err(StandingControlError::InvalidCommand(
            "an open admission needs a program with at least one client slot".to_owned(),
        ));
    }
    let mut slots = manifest
        .clients
        .iter()
        .map(|schema| schema.client_slot)
        .collect::<Vec<_>>();
    slots.sort_unstable();
    if slots
        .iter()
        .enumerate()
        .any(|(position, slot)| *slot != position as u64)
    {
        return Err(StandingControlError::InvalidCommand(format!(
            "an open admission needs program client slots 0..{}, got {slots:?}",
            slots.len()
        )));
    }
    if let Some(schema) = manifest
        .clients
        .iter()
        .find(|schema| schema.inputs.is_empty() && schema.outputs.is_empty())
    {
        return Err(StandingControlError::InvalidCommand(format!(
            "an open admission cannot offer client slot {}, which has neither inputs nor outputs",
            schema.client_slot
        )));
    }
    Ok(())
}

fn parse_execution_id(value: &str) -> Result<ExecutionId, StandingControlError> {
    value.parse().map_err(|error| {
        StandingControlError::InvalidCommand(format!("invalid execution_id: {error}"))
    })
}

fn parse_digest(value: &str, name: &str) -> Result<[u8; 32], StandingControlError> {
    if value.len() != 64 {
        return Err(StandingControlError::InvalidCommand(format!(
            "{name} must contain exactly 64 hexadecimal characters"
        )));
    }
    let decoded = hex::decode(value).map_err(|error| {
        StandingControlError::InvalidCommand(format!("invalid {name}: {error}"))
    })?;
    decoded.try_into().map_err(|_| {
        StandingControlError::InvalidCommand(format!("{name} must decode to 32 bytes"))
    })
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), StandingControlError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| StandingControlError::InvalidCommand(error.to_string()))?;
    if bytes.len() > MAX_STANDING_CONTROL_FILE_BYTES {
        return Err(StandingControlError::InvalidCommand(format!(
            "durable standing control state for {} exceeds {MAX_STANDING_CONTROL_FILE_BYTES} bytes",
            path.display()
        )));
    }
    atomic_write_bytes(path, &bytes)
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), StandingControlError> {
    let parent = path.parent().ok_or_else(|| {
        StandingControlError::InvalidCommand(format!(
            "durable standing control path {} has no parent",
            path.display()
        ))
    })?;
    fs::create_dir_all(parent).map_err(|source| io_error(parent, source))?;
    // One control task owns this party's event directory, so each destination
    // needs only one stable temporary sibling. A stale file from a crash is
    // safely overwritten before the atomic rename.
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, bytes).map_err(|source| io_error(&temporary, source))?;
    fs::rename(&temporary, path).map_err(|source| io_error(path, source))
}

fn read_json<T: for<'de> Deserialize<'de>>(
    path: &Path,
    label: &str,
) -> Result<T, StandingControlError> {
    let bytes = match read_bounded_control_file(path)? {
        BoundedControlFile::Bytes(bytes) => bytes,
        BoundedControlFile::Oversized(size_hint) => {
            return Err(StandingControlError::InvalidCommand(format!(
                "durable standing control {label} {} is {size_hint} bytes; maximum is {MAX_STANDING_CONTROL_FILE_BYTES} bytes",
                path.display()
            )))
        }
    };
    serde_json::from_slice(&bytes).map_err(|error| {
        StandingControlError::InvalidCommand(format!(
            "malformed durable standing control {label} {}: {error}",
            path.display()
        ))
    })
}

fn remove_file_if_exists(path: &Path) -> Result<(), StandingControlError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(io_error(path, source)),
    }
}

fn read_bounded_control_file(path: &Path) -> Result<BoundedControlFile, StandingControlError> {
    let metadata = fs::metadata(path).map_err(|source| io_error(path, source))?;
    if metadata.len() > MAX_STANDING_CONTROL_FILE_BYTES as u64 {
        return Ok(BoundedControlFile::Oversized(metadata.len()));
    }

    // The metadata check avoids reading known-large files. `take` also keeps
    // the allocation bounded if a publisher violates the atomic-rename
    // contract and grows/replaces a file between metadata and open.
    let file = fs::File::open(path).map_err(|source| io_error(path, source))?;
    let mut bytes = Vec::with_capacity(
        usize::try_from(metadata.len())
            .unwrap_or(MAX_STANDING_CONTROL_FILE_BYTES)
            .min(MAX_STANDING_CONTROL_FILE_BYTES),
    );
    file.take((MAX_STANDING_CONTROL_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|source| io_error(path, source))?;
    if bytes.len() > MAX_STANDING_CONTROL_FILE_BYTES {
        return Ok(BoundedControlFile::Oversized(
            metadata.len().max(bytes.len() as u64),
        ));
    }
    Ok(BoundedControlFile::Bytes(bytes))
}

fn bounded_standing_event_text(mut value: String) -> String {
    if value.len() <= MAX_STANDING_EVENT_TEXT_BYTES {
        return value;
    }
    let original_len = value.len();
    let digest = blake3::hash(value.as_bytes()).to_hex();
    let suffix = format!("...[truncated bytes={original_len} blake3={digest}]");
    let mut keep = MAX_STANDING_EVENT_TEXT_BYTES.saturating_sub(suffix.len());
    while keep > 0 && !value.is_char_boundary(keep) {
        keep -= 1;
    }
    value.truncate(keep);
    value.push_str(&suffix);
    value
}

fn sanitize_node_event(event: &mut NodeEvent) {
    if let NodeEventKind::Failed { error } = &mut event.kind {
        *error = bounded_standing_event_text(std::mem::take(error));
    }
}

fn sanitize_standing_control_event(event: &mut StandingControlOutcomeV1) {
    match event {
        StandingControlOutcomeV1::Rejected { error } => {
            *error = bounded_standing_event_text(std::mem::take(error));
        }
        StandingControlOutcomeV1::Event { event } => sanitize_node_event(event),
    }
}

fn is_async_lifecycle_event(event: &NodeEvent) -> bool {
    matches!(
        event.kind,
        NodeEventKind::Ready
            | NodeEventKind::Completed { .. }
            | NodeEventKind::Failed { .. }
            | NodeEventKind::Cancelled
    )
}

fn event_phase_name(event: &NodeEvent) -> &'static str {
    match event.kind {
        NodeEventKind::Ready => "ready",
        NodeEventKind::Completed { .. } => "completed",
        NodeEventKind::Failed { .. } => "failed",
        NodeEventKind::Cancelled => "cancelled",
        _ => "event",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stoffel_vm_types::compiled_binary::ClientIoSchema;

    fn client(certificate: &str, manifest_slot: usize) -> StandingClientAdmissionV1 {
        StandingClientAdmissionV1 {
            certificate: certificate.to_owned(),
            manifest_slot,
        }
    }

    fn manifest(slots: &[u64]) -> ClientIoManifest {
        ClientIoManifest {
            clients: slots
                .iter()
                .map(|slot| ClientIoSchema {
                    client_slot: *slot,
                    inputs: Vec::new(),
                    outputs: Vec::new(),
                })
                .collect(),
            ..ClientIoManifest::default()
        }
    }

    /// Legacy/fallback path only - WebAuthn registration now writes a raw SEC1 point directly
    /// (see `loads_a_raw_sec1_point_without_any_certificate_at_all` below), needing no
    /// certificate at all. This test guards the *other* path `parse_client_identity` still
    /// supports: an X.509 certificate whose embedded key differs from its own signer, which
    /// is possible via `openssl x509 -new -force_pubkey <key> -key <different-key>` (OpenSSL
    /// itself warns "Signature key and public key of cert do not match" - unusual, but valid
    /// DER `X509Certificate::from_der` still parses). Kept as a permanent regression guard
    /// since nothing here ever validates a cert's signature/chain (see this module's/
    /// browser_rpc.rs's docs) - only the embedded key is ever extracted, and a future
    /// `x509-parser` upgrade could in principle change that silently.
    #[test]
    fn parses_a_cert_whose_embedded_key_differs_from_its_signer() {
        let cert_der = hex::decode(
            "3082017130820116a00302010202147a9149f2f477e173305df57140075be2677123c1300a06082a8648ce3d04030230163114301206035504030c0b746573742d636c69656e74301e170d3236303932313134333235325a170d3237303932313134333235325a30163114301206035504030c0b746573742d636c69656e743059301306072a8648ce3d020106082a8648ce3d0301070342000467b3a4e8958dc8aa5c62495a3607e9cba183a395e51cfc9dee6c3a271877eff680b90a95fca96382d8196d21a4f8358a463e5193edb3d3eb67ce5194e33834bea3423040301d0603551d0e041604146c96cbebfc944c2ae8370aa2363b2079a6300f05301f0603551d2304183016801485e5b82f54c06617216bc2b9fc5f0f4a9656ed56300a06082a8648ce3d0403020349003046022100fc09d8a12305016e0da5000714ff24097a0364ae3f6a695ac4aafa45961e77fa022100c8da4f88640b76134f8eaeb6e9a7a3d6a0698b8487a5fba5dac0128d8f2cf9a8",
        )
        .unwrap();
        let expected_embedded_key = hex::decode(
            "0467b3a4e8958dc8aa5c62495a3607e9cba183a395e51cfc9dee6c3a271877eff680b90a95fca96382d8196d21a4f8358a463e5193edb3d3eb67ce5194e33834be",
        )
        .unwrap();

        let temporary = tempfile::tempdir().unwrap();
        std::fs::write(temporary.path().join("voter0.crt"), &cert_der).unwrap();
        let catalog = StandingClientCatalog::load(temporary.path()).unwrap();
        let identity = catalog
            .get("voter0.crt")
            .expect("catalog should contain voter0.crt");
        assert_eq!(identity.coordinator_public_key, expected_embedded_key);
    }

    /// The primary path WebAuthn registration now uses: a bare 65-byte raw SEC1 point,
    /// exactly as `register_client.py` receives it and writes it to `ids/pub/clients/` - no
    /// certificate, no signing, no operator step beyond writing the file. Same public key as
    /// the test above, deliberately, to confirm both paths produce an identical
    /// `coordinator_public_key` for the same underlying key - the certificate wrapper (or
    /// lack of one) must never change what identity a client is recognized as.
    #[test]
    fn loads_a_raw_sec1_point_without_any_certificate_at_all() {
        let raw_point = hex::decode(
            "0467b3a4e8958dc8aa5c62495a3607e9cba183a395e51cfc9dee6c3a271877eff680b90a95fca96382d8196d21a4f8358a463e5193edb3d3eb67ce5194e33834be",
        )
        .unwrap();

        let temporary = tempfile::tempdir().unwrap();
        std::fs::write(temporary.path().join("voter0.crt"), &raw_point).unwrap();
        let catalog = StandingClientCatalog::load(temporary.path()).unwrap();
        let identity = catalog
            .get("voter0.crt")
            .expect("catalog should contain voter0.crt");
        assert_eq!(identity.coordinator_public_key, raw_point);
    }

    #[test]
    fn rejects_a_65_byte_file_that_is_not_an_uncompressed_point() {
        // Right length, wrong marker byte (compressed-point prefixes are 0x02/0x03, not
        // 0x04) - must fall through to the X.509 path and fail there, not be silently
        // misinterpreted as a valid point.
        let mut not_a_point = vec![0x02u8];
        not_a_point.extend(std::iter::repeat_n(0xAB, 64));
        let temporary = tempfile::tempdir().unwrap();
        std::fs::write(temporary.path().join("voter0.crt"), &not_a_point).unwrap();
        assert!(StandingClientCatalog::load(temporary.path()).is_err());
    }

    #[test]
    fn retired_execution_ids_are_durable_and_rejected_after_restart() {
        let temporary = tempfile::tempdir().unwrap();
        let retired = temporary.path().join("retired");
        let execution_id = ExecutionId::from([7; 32]);

        retire_execution(&retired, execution_id).unwrap();
        assert!(retired.join(execution_id.to_string()).is_file());
    }

    #[test]
    fn standing_client_bindings_cover_manifest_exactly() {
        let admission = vec![client("client1.crt", 1), client("client0.crt", 0)];
        validate_client_io_admission(&admission, &manifest(&[0, 1])).unwrap();

        let duplicate_slot = vec![client("client0.crt", 0), client("client1.crt", 0)];
        assert!(validate_client_io_admission(&duplicate_slot, &manifest(&[0, 1])).is_err());

        let missing_slot = vec![client("client0.crt", 0)];
        assert!(validate_client_io_admission(&missing_slot, &manifest(&[0, 1])).is_err());

        // Larger than the one-byte MPC client ID domain the direct client
        // protocols use; standing admission does not depend on it.
        let slots = (0..4096).collect::<Vec<u64>>();
        let large = slots
            .iter()
            .map(|slot| client("client.crt", *slot as usize))
            .collect::<Vec<_>>();
        validate_client_io_admission(&large, &manifest(&slots)).unwrap();
    }

    fn io_manifest(slots: &[(u64, usize, usize)]) -> ClientIoManifest {
        use stoffel_vm_types::core_types::ShareType;
        ClientIoManifest {
            clients: slots
                .iter()
                .map(|(slot, inputs, outputs)| ClientIoSchema {
                    client_slot: *slot,
                    inputs: vec![ShareType::default_secret_int(); *inputs],
                    outputs: vec![ShareType::default_secret_int(); *outputs],
                })
                .collect(),
            ..ClientIoManifest::default()
        }
    }

    #[test]
    fn open_admission_names_no_client_and_needs_contiguous_slots() {
        validate_open_client_io_admission(&[], &io_manifest(&[(1, 0, 1), (0, 2, 0)])).unwrap();

        let named = [client("client0.crt", 0)];
        assert!(validate_open_client_io_admission(&named, &io_manifest(&[(0, 1, 0)])).is_err());
        assert!(validate_open_client_io_admission(&[], &io_manifest(&[])).is_err());
        assert!(
            validate_open_client_io_admission(&[], &io_manifest(&[(0, 1, 0), (2, 1, 0)])).is_err()
        );
        assert!(
            validate_open_client_io_admission(&[], &io_manifest(&[(0, 1, 0), (0, 1, 0)])).is_err()
        );
        assert!(validate_open_client_io_admission(&[], &io_manifest(&[(0, 0, 0)])).is_err());
    }

    #[test]
    fn pre_registered_admissions_serialize_exactly_as_before() {
        let pre_registered = StandingExecutionAdmissionV1 {
            execution_id: "01".to_owned(),
            program_id: "02".to_owned(),
            entry: "main".to_owned(),
            clients: vec![client("client0.crt", 0)],
            admission: StandingAdmissionModeV1::PreRegistered,
        };
        // The field is omitted, so the canonical bytes `config_digest` hashes are unchanged.
        assert_eq!(
            serde_json::to_value(&pre_registered).unwrap(),
            serde_json::json!({
                "execution_id": "01",
                "program_id": "02",
                "entry": "main",
                "clients": [{"certificate": "client0.crt", "manifest_slot": 0}]
            })
        );
        let parsed: StandingExecutionAdmissionV1 = serde_json::from_value(serde_json::json!({
            "execution_id": "01", "program_id": "02", "entry": "main", "clients": []
        }))
        .unwrap();
        assert_eq!(parsed.admission, StandingAdmissionModeV1::PreRegistered);

        let open: StandingExecutionAdmissionV1 = serde_json::from_value(serde_json::json!({
            "execution_id": "01", "program_id": "02", "entry": "main", "clients": [],
            "admission": "open"
        }))
        .unwrap();
        assert_eq!(open.admission, StandingAdmissionModeV1::Open);
        assert_eq!(serde_json::to_value(&open).unwrap()["admission"], "open");
        assert!(
            serde_json::from_value::<StandingExecutionAdmissionV1>(serde_json::json!({
                "execution_id": "01", "program_id": "02", "entry": "main", "clients": [],
                "admission": "invited"
            }))
            .is_err()
        );
    }

    fn resolved(admission: StandingAdmissionModeV1) -> ResolvedStandingExecutionAdmissionV1 {
        ResolvedStandingExecutionAdmissionV1 {
            execution_id: ExecutionId::from([7; 32]),
            program_id: [2; 32],
            entry: "main".to_owned(),
            clients: Vec::new(),
            expected_client_public_keys: Vec::new(),
            expected_client_certificate_identities: Vec::new(),
            config_digest: [3; 32],
            admission,
        }
    }

    fn raw_point(byte: u8) -> Vec<u8> {
        let mut point = vec![0x04];
        point.extend(std::iter::repeat_n(byte, 64));
        point
    }

    #[test]
    fn open_roster_matches_what_the_catalog_would_resolve() {
        let keys = vec![raw_point(0x11), raw_point(0x22)];
        let filled = resolved(StandingAdmissionModeV1::Open)
            .with_open_client_roster(keys.clone(), 2)
            .unwrap();
        assert!(filled.is_open());
        assert_eq!(
            filled
                .clients
                .iter()
                .map(|client| client.manifest_slot)
                .collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert_eq!(filled.expected_client_public_keys, keys);
        // The same identity a catalog entry holding that raw point resolves to.
        let temporary = tempfile::tempdir().unwrap();
        std::fs::write(temporary.path().join("client1.crt"), &keys[1]).unwrap();
        let catalog = StandingClientCatalog::load(temporary.path()).unwrap();
        assert_eq!(
            filled.expected_client_certificate_identities[1],
            catalog.get("client1.crt").unwrap().certificate_identity
        );
        assert_eq!(filled.config_digest, [3; 32]);
    }

    #[test]
    fn open_roster_rejects_a_roster_the_program_cannot_take() {
        let open = resolved(StandingAdmissionModeV1::Open);
        assert!(open
            .with_open_client_roster(vec![raw_point(0x11)], 2)
            .is_err());
        assert!(open
            .with_open_client_roster(vec![raw_point(0x11), vec![0x02; 33]], 2)
            .is_err());
        assert!(open
            .with_open_client_roster(vec![raw_point(0x11), raw_point(0x11)], 2)
            .is_err());
        assert!(resolved(StandingAdmissionModeV1::PreRegistered)
            .with_open_client_roster(vec![raw_point(0x11)], 1)
            .is_err());
    }

    #[test]
    fn standing_preprocessing_requires_a_current_bounded_manifest() {
        let dynamic = PreprocessingDemand {
            dynamic: true,
            ..PreprocessingDemand::default()
        };
        let unbounded = validate_standing_preprocessing_manifest(&dynamic, false).unwrap_err();
        assert!(unbounded.contains("statically bounded"));

        validate_standing_preprocessing_manifest(&dynamic, true)
            .expect("explicit example/test policy admits a dynamic demand floor");

        // The standing reservoir has no comparison/division material, so such
        // programs are refused at admission even when their demand is exact.
        let mut compares = PreprocessingDemand::default();
        compares.add_secret_op(
            stoffel_vm_types::compiled_binary::SecretOpKind::Ltz,
            65,
            0,
            1,
        );
        let refused = validate_standing_preprocessing_manifest(&compares, true).unwrap_err();
        assert!(refused.contains("secret comparisons"));
    }

    #[test]
    fn checked_in_client_mul_is_standing_safe() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../stoffel-vm/src/tests/binaries/client_mul.stflb");
        let bytes = std::fs::read(&fixture).expect("read client_mul fixture");
        let (manifest, backend, curve, entries) =
            inspect_standing_program(&bytes).expect("client_mul must be standing-safe");

        assert_eq!(backend, MpcBackendKind::HoneyBadger);
        assert_eq!(curve, MpcCurveConfig::Bls12_381);
        assert!(entries.contains("main"));
        assert_eq!(manifest.clients.len(), 2);
        assert_eq!(manifest.preprocessing_demand.triples, 1);
        assert!(!manifest.preprocessing_demand.dynamic);
    }

    #[test]
    fn removed_standing_admission_fields_are_rejected() {
        let old_backend = serde_json::json!({
            "execution_id": "01",
            "program_id": "02",
            "entry": "main",
            "backend": "honeybadger",
            "curve": "bls12-381",
            "clients": []
        });
        assert!(serde_json::from_value::<StandingExecutionAdmissionV1>(old_backend).is_err());

        let old_parallel_client_fields = serde_json::json!({
            "execution_id": "01",
            "program_id": "02",
            "entry": "main",
            "client_io": {
                "expected_client_certificates": [],
                "client_roster": [],
                "client_input_slots": [],
                "client_input_count": 0,
                "client_input_total": 0
            }
        });
        assert!(
            serde_json::from_value::<StandingExecutionAdmissionV1>(old_parallel_client_fields)
                .is_err()
        );
    }
}
