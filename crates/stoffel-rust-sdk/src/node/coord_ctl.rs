//! The operator's side of the coordinator's execution control plane.
//!
//! A standing deployment's executions used to be driven by writing JSON command
//! files into a directory every node had mounted, which made the mount the
//! authorization boundary: whoever could write it could admit an execution on
//! every party and name its clients. The coordinator is the trusted party now.
//! This is how an operator asks it to run something — over the same mutually
//! authenticated link everything else uses, authorized by the operator
//! certificate the coordinator was started with and by nothing else.
//!
//! It prints what the coordinator minted. A node is never told an execution
//! identity by an operator: it learns every execution from the coordinator's own
//! stream. The printed identity is for the operator, and for the MPC clients it
//! hands inputs to, which are not on the node roster and so are not published
//! anything.

use std::collections::BTreeSet;
use std::fs;
use std::num::NonZeroU32;
use std::process::exit;

use crate::cohort_trust::{
    load_cohort_ca_root, parse_endpoint, resolve_cohort_trust, ALLOW_SELF_SIGNED_COHORT_FLAG,
    COHORT_CA_ROOT_FLAG,
};
use stoffel_mpc_coordinator_off_chain::{
    CoordinatorLink, DirectInputs, DurableStorage, ExecutionRequest, OptionalClients,
    STORAGE_SCOPE_PAGE_SIZE,
};
use stoffel_mpc_coordinator_shared::{
    AdmissionPolicy, ClientIdentity, ClientIndex, ClientPool, ClientSlotSpec, ClientSlotTable,
    ExecutionDeadlines, ExecutionId, PinError, PreRegisteredClient, ServerPin, SpkiDer,
    UnixSeconds,
};
use stoffel_vm::net::program_id_from_bytes;

const USAGE: &str = r#"stoffel coord-ctl — tell an off-chain coordinator what to run

Usage:
  stoffel coord-ctl submit --coordinator <host:port> --coord-cert <path>
                           --cert <path> --key <path>
                           (--program <64-hex> | --program-file <path>)
                           [--entry <name>] [--client-slots <in:out,...>]
                           [--client <slot>=<cert path> ...]
                           [--optional-client <slot>=<cert path> ...]
                           [--tenant-id <64-hex> [--storage-instance-id <64-hex>]]
                           [--optional-clients <n> --optional-window <seconds>
                            [--optional-inputs <n>]]
                           [--direct-inputs [--client-grace-period <seconds>]]
                           [--association-timeout-secs <n>] [--input-timeout-secs <n>]
                           [--cohort-ca-root <path> | --allow-self-signed-cohort]

  stoffel coord-ctl abort  --coordinator <host:port> --coord-cert <path>
                           --cert <path> --key <path> --execution <64-hex>
                           [--cohort-ca-root <path> | --allow-self-signed-cohort]

  stoffel coord-ctl list-tenants --coordinator <host:port> --coord-cert <path>
                           --cert <path> --key <path> [--json]
                           [--cohort-ca-root <path> | --allow-self-signed-cohort]

  stoffel coord-ctl list-storage-scopes --coordinator <host:port> --coord-cert <path>
                           --cert <path> --key <path> [--tenant-id <64-hex>]
                           [--program-id <64-hex>] [--storage-instance-id <64-hex>] [--json]
                           [--cohort-ca-root <path> | --allow-self-signed-cohort]

The coordinator mints every execution identity itself and publishes it to the
roster, so this tool never names one: `submit` prints
`<execution id> <registration nonce>` on one line.

  --coord-cert    The coordinator's certificate (DER). Its key is pinned, so no
                  other server can answer for it.
  --cohort-ca-root
                  The cohort's CA root (PEM or DER). The coordinator must also
                  present a certificate issued under it for the DNS name in
                  --coordinator. Required, unless the coordinator is on a loopback
                  address or --allow-self-signed-cohort accepts a self-signed
                  certificate (local development only).
  --cert/--key    The operator identity (DER certificate, PKCS#8 DER key). The
                  coordinator admits it only if it was started with this
                  certificate in --operator-certs.
  --program-file  A compiled artifact whose content address is computed here, so
                  an operator need not hash it separately.
  --tenant-id     Tenant resolved by the operator. Selects durable storage.
  --storage-instance-id
                  Stable instance ID assigned by the operator. With a tenant
                  and no instance ID, the scope is tenant-wide for this build.
  --optional-clients
                  A pool of this many optional client slots besides
                  --client-slots, numbered from 0 on its own, for a program
                  that reads OptionalClientStore. The execution runs with those
                  that connect within --optional-window seconds of input-mask
                  reservation opening. Clients join one with --optional-slot.
                  Under pre-registration, name each one's certificate with
                  --optional-client.
  --direct-inputs The clients send their inputs straight to the parties, which
                  wait --client-grace-period seconds (default 30) for the
                  clients to reach them all; a required client missing then
                  aborts the execution, an optional one is left out. The
                  grace period is independent of --optional-window, which
                  bounds only how long open optional clients may bind their
                  slots at the coordinator. Clients
                  run with --client-transport-servers; a pre-registered one
                  never contacts the coordinator. Any one party can leave a
                  client out or, for a required one, abort the execution, but
                  learns no input by doing so.
  --optional-inputs
                  The inputs each optional client sends. Read from
                  --program-file when not given.
  --client-slots  <inputs>:<outputs> per client slot, in slot order.
  --client        One pre-registered client per flag: its DER certificate, or its
                  raw 65-byte P-256 public key (a passkey has no certificate).
                  The flags go in the execution-local
                  ordinal order the MPC backend numbers clients by. That ordinal
                  and the program slot are different index spaces and need not
                  agree, so the order matters.
  --optional-client
                  One pre-registered optional client per flag, <slot>=<path>
                  with the slot numbered within the optional pool.
  --open-admission
                  Let any certificate holder bind a free slot, first come first
                  served, instead of pre-registering the clients, for when they
                  are not known at submission. A standing node runs such an
                  execution only if it was started with --allow-open-admission.
"#;

fn fail(message: impl AsRef<str>) -> ! {
    eprintln!("Error: {}", message.as_ref());
    exit(2);
}

/// Usage on stderr, exit 2: the arguments were wrong.
fn usage() -> ! {
    eprint!("{USAGE}");
    exit(2);
}

/// Usage on stdout, exit 0: `--help` asked for it.
fn help() -> ! {
    print!("{USAGE}");
    exit(0);
}

#[derive(Default)]
struct Flags {
    coordinator: Option<String>,
    coord_cert: Option<String>,
    cert: Option<String>,
    key: Option<String>,
    program: Option<String>,
    program_file: Option<String>,
    entry: Option<String>,
    client_slots: Vec<String>,
    clients: Vec<String>,
    execution: Option<String>,
    tenant_id: Option<[u8; 32]>,
    storage_instance_id: Option<[u8; 32]>,
    optional_clients: Option<NonZeroU32>,
    optional_client_certs: Vec<String>,
    optional_window: Option<NonZeroU32>,
    optional_inputs: Option<u64>,
    direct_inputs: bool,
    client_grace_period: Option<NonZeroU32>,
    query_program: Option<[u8; 32]>,
    json: bool,
    open_admission: bool,
    cohort_ca_root: Option<String>,
    allow_self_signed_cohort: bool,
    association_timeout_secs: u64,
    input_timeout_secs: u64,
}

fn parse_flags(arguments: &[String]) -> Flags {
    let mut flags = Flags {
        association_timeout_secs: 3600,
        input_timeout_secs: 7200,
        ..Flags::default()
    };
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        let mut value = || {
            arguments
                .next()
                .cloned()
                .unwrap_or_else(|| fail(format!("{argument} requires a value")))
        };
        match argument.as_str() {
            "--coordinator" => flags.coordinator = Some(value()),
            "--coord-cert" => flags.coord_cert = Some(value()),
            "--cert" => flags.cert = Some(value()),
            "--key" => flags.key = Some(value()),
            "--program" => flags.program = Some(value()),
            "--program-file" => flags.program_file = Some(value()),
            "--entry" => flags.entry = Some(value()),
            "--execution" => flags.execution = Some(value()),
            "--tenant-id" => flags.tenant_id = Some(parse_digest(argument, &value())),
            "--storage-instance-id" => {
                flags.storage_instance_id = Some(parse_digest(argument, &value()))
            }
            "--program-id" => flags.query_program = Some(parse_digest(argument, &value())),
            "--json" => flags.json = true,
            "--client-slots" => flags.client_slots.extend(split_list(&value())),
            "--client" => flags.clients.extend(split_list(&value())),
            "--optional-client" => flags.optional_client_certs.extend(split_list(&value())),
            "--association-timeout-secs" => {
                flags.association_timeout_secs =
                    parse_seconds("--association-timeout-secs", &value())
            }
            "--input-timeout-secs" => {
                flags.input_timeout_secs = parse_seconds("--input-timeout-secs", &value())
            }
            "--open-admission" => flags.open_admission = true,
            "--optional-clients" => {
                flags.optional_clients = Some(parse_positive("--optional-clients", &value()))
            }
            "--direct-inputs" => flags.direct_inputs = true,
            "--client-grace-period" => {
                flags.client_grace_period = Some(parse_positive("--client-grace-period", &value()))
            }
            "--optional-window" => {
                flags.optional_window = Some(parse_positive("--optional-window", &value()))
            }
            "--optional-inputs" => {
                flags.optional_inputs =
                    Some(parse_positive("--optional-inputs", &value()).get().into())
            }
            COHORT_CA_ROOT_FLAG => flags.cohort_ca_root = Some(value()),
            ALLOW_SELF_SIGNED_COHORT_FLAG => flags.allow_self_signed_cohort = true,
            "-h" | "--help" => help(),
            other => fail(format!("unknown argument {other}")),
        }
    }
    flags
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_seconds(flag: &str, value: &str) -> u64 {
    value
        .parse()
        .unwrap_or_else(|error| fail(format!("{flag}: {error}")))
}

fn required(flag: &str, value: Option<String>) -> String {
    value.unwrap_or_else(|| fail(format!("{flag} is required")))
}

/// `stoffel coord-ctl`: submit an execution to, or abort one on, an off-chain
/// coordinator.
///
/// A process entry point. It parses `args` (everything after `coord-ctl`) and
/// calls [`std::process::exit`] on any error, so it must run as the body of its
/// own process — never from embedding code.
pub async fn run(args: Vec<std::ffi::OsString>) -> std::process::ExitCode {
    // A process installs one provider; a second install is refused, not fatal.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let arguments = args
        .into_iter()
        .map(|argument| {
            argument.into_string().unwrap_or_else(|argument| {
                fail(format!("argument {argument:?} is not valid UTF-8"))
            })
        })
        .collect::<Vec<_>>();
    let Some((command, rest)) = arguments.split_first() else {
        usage();
    };
    if command == "-h" || command == "--help" {
        help();
    }
    let flags = parse_flags(rest);

    let coordinator = required("--coordinator", flags.coordinator.clone());
    let (host, port) = parse_endpoint(&coordinator)
        .unwrap_or_else(|error| fail(format!("--coordinator: {error}")));
    let cohort_ca_root = flags
        .cohort_ca_root
        .as_ref()
        .map(load_cohort_ca_root)
        .transpose()
        .unwrap_or_else(|error| fail(error));
    let trust = resolve_cohort_trust(
        cohort_ca_root,
        flags.allow_self_signed_cohort,
        [host.as_str()],
        [],
    )
    .unwrap_or_else(|error| fail(error.to_string()));

    let coord_cert_path = required("--coord-cert", flags.coord_cert.clone());
    let coord_cert = read_file(&coord_cert_path);
    let coordinator_key = SpkiDer::from_certificate_der(&coord_cert)
        .unwrap_or_else(|error| fail(format!("--coord-cert {coord_cert_path}: {error}")));
    let cert_path = required("--cert", flags.cert.clone());
    let cert = read_file(&cert_path);
    let key = read_file(&required("--key", flags.key.clone()));

    let pin = ServerPin::Exact(coordinator_key);
    let link =
        CoordinatorLink::connect_with_server_identity(&host, port, &pin, None, cert, key, trust)
            .await
            .unwrap_or_else(|error| {
                fail(format!(
                    "connect to the coordinator at {host}:{port}: {error}"
                ))
            });

    match command.as_str() {
        "submit" => submit(&link, &flags).await,
        "abort" => abort(&link, &flags).await,
        "list-tenants" => list_storage(&link, &flags, true).await,
        "list-storage-scopes" => list_storage(&link, &flags, false).await,
        other => fail(format!("unknown command {other}")),
    }
    std::process::ExitCode::SUCCESS
}

/// The inputs each optional client of a compiled program sends.
fn optional_input_count(program: &[u8]) -> u64 {
    let binary = stoffel_vm_types::compiled_binary::CompiledBinary::deserialize(
        &mut std::io::Cursor::new(program),
    )
    .unwrap_or_else(|error| fail(format!("read --program-file: {error:?}")));
    let Some(optional) = binary.client_io_manifest.optional_client_inputs else {
        fail("the program does not read OptionalClientStore, so it takes no optional clients");
    };
    if optional.inputs.is_empty() {
        fail("the program's optional clients send no inputs");
    }
    optional.inputs.len() as u64
}

/// How long the parties of a party-direct execution wait for its clients, unless
/// `--client-grace-period` says otherwise.
const DEFAULT_CLIENT_GRACE_PERIOD: NonZeroU32 = NonZeroU32::new(30).unwrap();

fn direct_inputs(
    direct: bool,
    grace_period: Option<NonZeroU32>,
) -> Result<Option<DirectInputs>, &'static str> {
    match (direct, grace_period) {
        (false, None) => Ok(None),
        (false, Some(_)) => Err("--client-grace-period requires --direct-inputs"),
        (true, grace_period) => Ok(Some(DirectInputs {
            grace_period_seconds: grace_period.unwrap_or(DEFAULT_CLIENT_GRACE_PERIOD),
        })),
    }
}

fn parse_positive(flag: &str, value: &str) -> NonZeroU32 {
    value
        .parse()
        .unwrap_or_else(|_| fail(format!("{flag} takes a positive number, not {value:?}")))
}

async fn submit(link: &CoordinatorLink, flags: &Flags) {
    if flags.storage_instance_id.is_some() && flags.tenant_id.is_none() {
        fail("--storage-instance-id requires --tenant-id");
    }
    let program_hash = match (&flags.program, &flags.program_file) {
        (Some(_), Some(_)) => fail("--program and --program-file name the same thing; pass one"),
        (Some(hex), None) => parse_digest("--program", hex),
        (None, Some(path)) => program_id_from_bytes(&read_file(path)),
        (None, None) => fail("submit requires --program or --program-file"),
    };
    let optional_clients = match (flags.optional_clients, flags.optional_window) {
        (None, None) => {
            if flags.optional_inputs.is_some() {
                fail("--optional-inputs requires --optional-clients");
            }
            None
        }
        (Some(count), Some(window_seconds)) => {
            let input_count = flags.optional_inputs.unwrap_or_else(|| {
                let Some(path) = &flags.program_file else {
                    fail("--optional-clients with --program needs --optional-inputs");
                };
                optional_input_count(&read_file(path))
            });
            Some(OptionalClients {
                count,
                input_count: u32::try_from(input_count)
                    .ok()
                    .and_then(NonZeroU32::new)
                    .unwrap_or_else(|| fail("--optional-inputs is out of range")),
                window_seconds,
            })
        }
        _ => fail("--optional-clients and --optional-window go together"),
    };
    if optional_clients.is_none() && !flags.optional_client_certs.is_empty() {
        fail("--optional-client requires --optional-clients");
    }
    let client_slots = flags
        .client_slots
        .iter()
        .map(|slot| parse_slot(slot))
        .collect::<Vec<_>>();
    let now = UnixSeconds::now();
    let request = ExecutionRequest {
        direct_inputs: direct_inputs(flags.direct_inputs, flags.client_grace_period)
            .unwrap_or_else(|error| fail(error)),
        optional_clients,
        storage: flags.tenant_id.map(|tenant_id| DurableStorage {
            tenant_id,
            storage_instance_id: flags.storage_instance_id,
        }),
        program_hash,
        entry: flags.entry.clone().unwrap_or_else(|| "main".to_owned()),
        client_slots: ClientSlotTable::new(client_slots),
        // Pre-registration is the default because it is the fail-closed one and
        // the only one a standing node admits unless told otherwise: under an open policy any
        // certificate holder that can reach the coordinator may bind a slot of
        // a program the deployment holds. A program with no client slots is
        // pre-registered with no clients, which is not the same as open.
        admission: if flags.open_admission {
            if !flags.clients.is_empty() || !flags.optional_client_certs.is_empty() {
                fail("--open-admission and --client are different policies; pass one");
            }
            AdmissionPolicy::Open
        } else {
            AdmissionPolicy::PreRegistered {
                clients: flags
                    .clients
                    .iter()
                    .map(|entry| parse_client(entry, ClientPool::Required))
                    .chain(
                        flags
                            .optional_client_certs
                            .iter()
                            .map(|entry| parse_client(entry, ClientPool::Optional)),
                    )
                    .collect(),
            }
        },
        deadlines: Some(ExecutionDeadlines {
            association: UnixSeconds(now.0.saturating_add(flags.association_timeout_secs)),
            input: UnixSeconds(now.0.saturating_add(flags.input_timeout_secs)),
        }),
    };
    let submitted = link
        .submit_execution(request)
        .await
        .unwrap_or_else(|error| fail(format!("the coordinator refused the submission: {error}")));
    println!(
        "{} {}",
        submitted.execution_id, submitted.registration_nonce
    );
}

async fn list_storage(link: &CoordinatorLink, flags: &Flags, tenants_only: bool) {
    let mut scopes = Vec::new();
    let mut after = None;
    loop {
        let page = link
            .list_storage_scopes(after)
            .await
            .unwrap_or_else(|error| fail(format!("list durable storage: {error}")));
        let exhausted = page.len() < STORAGE_SCOPE_PAGE_SIZE;
        after = page.last().copied();
        scopes.extend(page.into_iter().filter(|scope| {
            flags
                .tenant_id
                .is_none_or(|id| id == scope.storage.tenant_id)
                && flags
                    .query_program
                    .is_none_or(|id| id == scope.program_hash)
                && flags
                    .storage_instance_id
                    .is_none_or(|id| scope.storage.storage_instance_id == Some(id))
        }));
        if exhausted {
            break;
        }
    }

    if tenants_only {
        let tenants = scopes
            .into_iter()
            .map(|scope| hex::encode(scope.storage.tenant_id))
            .collect::<BTreeSet<_>>();
        if flags.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&tenants).expect("encode tenant IDs")
            );
        } else {
            for tenant in tenants {
                println!("{tenant}");
            }
        }
    } else if flags.json {
        let scopes: Vec<_> = scopes
            .iter()
            .map(|scope| {
                serde_json::json!({
                    "tenant_id": hex::encode(scope.storage.tenant_id),
                    "program_id": hex::encode(scope.program_hash),
                    "storage_instance_id": scope.storage.storage_instance_id.map(hex::encode),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&scopes).expect("encode storage scopes")
        );
    } else {
        println!("TENANT_ID\tPROGRAM_ID\tSTORAGE_INSTANCE_ID");
        for scope in scopes {
            println!(
                "{}\t{}\t{}",
                hex::encode(scope.storage.tenant_id),
                hex::encode(scope.program_hash),
                scope
                    .storage
                    .storage_instance_id
                    .map(hex::encode)
                    .as_deref()
                    .unwrap_or("-")
            );
        }
    }
}

async fn abort(link: &CoordinatorLink, flags: &Flags) {
    let execution = required("--execution", flags.execution.clone());
    let execution_id = ExecutionId::from_bytes(parse_digest("--execution", &execution));
    link.abort_execution(execution_id)
        .await
        .unwrap_or_else(|error| fail(format!("the coordinator refused the abort: {error}")));
    println!("{execution_id} aborted");
}

fn read_file(path: &str) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| fail(format!("read {path}: {error}")))
}

fn parse_digest(flag: &str, value: &str) -> [u8; 32] {
    hex::decode(value)
        .unwrap_or_else(|error| fail(format!("{flag} is not hexadecimal: {error}")))
        .try_into()
        .unwrap_or_else(|_| fail(format!("{flag} must be 64 hexadecimal characters")))
}

fn parse_slot(value: &str) -> ClientSlotSpec {
    let (inputs, outputs) = value.split_once(':').unwrap_or_else(|| {
        fail(format!(
            "--client-slots entry {value:?} must be <inputs>:<outputs>"
        ))
    });
    ClientSlotSpec {
        input_count: inputs.trim().parse().unwrap_or_else(|error| {
            fail(format!("--client-slots input count in {value:?}: {error}"))
        }),
        output_count: outputs.trim().parse().unwrap_or_else(|error| {
            fail(format!("--client-slots output count in {value:?}: {error}"))
        }),
    }
}

/// `<slot>=<path>`, a certificate or a raw public key. Only the client's public key is
/// published to the nodes, so a node admits only clients it already holds a file for.
fn parse_client(value: &str, pool: ClientPool) -> PreRegisteredClient {
    let (slot, path) = value.split_once('=').unwrap_or_else(|| {
        fail(format!(
            "--client entry {value:?} must be <slot>=<cert path>"
        ))
    });
    let slot = slot
        .trim()
        .parse::<u32>()
        .unwrap_or_else(|error| fail(format!("--client slot in {value:?}: {error}")));
    let identity = client_identity(&read_file(path.trim()))
        .unwrap_or_else(|error| fail(format!("client certificate {path:?}: {error}")));
    PreRegisteredClient {
        identity,
        client_slot: ClientIndex(slot),
        pool,
    }
}

/// Reads the same client files a node's `--client-cert-dir` does: a DER certificate, or the
/// raw uncompressed P-256 point a passkey registration leaves, which has no certificate.
fn client_identity(bytes: &[u8]) -> Result<ClientIdentity, PinError> {
    if bytes.len() == 65 && bytes[0] == 0x04 {
        return Ok(bytes.to_vec());
    }
    Ok(SpkiDer::from_certificate_der(bytes)?.client_identity())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_inputs_take_a_grace_period_that_defaults_to_thirty_seconds() {
        let seconds = |value| NonZeroU32::new(value).unwrap();
        assert_eq!(direct_inputs(false, None), Ok(None));
        assert_eq!(
            direct_inputs(true, None),
            Ok(Some(DirectInputs {
                grace_period_seconds: seconds(30)
            }))
        );
        assert_eq!(
            direct_inputs(true, Some(seconds(5))),
            Ok(Some(DirectInputs {
                grace_period_seconds: seconds(5)
            }))
        );
        assert!(direct_inputs(false, Some(seconds(5))).is_err());
        let flags = parse_flags(&["--direct-inputs".to_owned()]);
        assert!(flags.direct_inputs && flags.client_grace_period.is_none());
        let flags = parse_flags(&[
            "--direct-inputs".to_owned(),
            "--client-grace-period".to_owned(),
            "7".to_owned(),
        ]);
        assert_eq!(flags.client_grace_period, Some(seconds(7)));
    }

    #[test]
    fn a_client_file_is_a_certificate_or_its_raw_public_key() {
        let certificate = rcgen::generate_simple_self_signed(vec!["client".to_owned()]).unwrap();
        let from_certificate = client_identity(certificate.cert.der()).unwrap();
        assert_eq!(from_certificate.len(), 65);
        assert_eq!(
            client_identity(&from_certificate).unwrap(),
            from_certificate
        );

        assert!(client_identity(&from_certificate[..64]).is_err());
        let mut compressed = from_certificate[..33].to_vec();
        compressed[0] = 0x02;
        assert!(client_identity(&compressed).is_err());
    }
}
