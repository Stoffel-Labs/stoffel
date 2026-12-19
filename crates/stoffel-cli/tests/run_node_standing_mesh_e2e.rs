use std::collections::HashMap;
use std::time::Duration;

use std::num::NonZeroU32;
use stoffel::node::{
    run_on_standing_mesh, run_on_standing_mesh_with_admission, AdmissionPolicyKind,
    LocalClientInput, StandingMesh, StandingMeshConfig, StandingMeshLayout, StandingRunRequest,
    StandingRunTimeouts,
};

use stoffel_mpc_coordinator_off_chain::{DirectInputs, ExecutionRequest, OptionalClients};
use stoffel_mpc_coordinator_shared::{
    self_signed_certs, AdmissionPolicy, ClientIndex, ClientPool, ClientSlotSpec, ClientSlotTable,
    ExecutionDeadlines, PreRegisteredClient, SpkiDer, UnixSeconds,
};
use stoffel_vm_types::compiled_binary::MpcBackend;

const PARTIES: usize = 5;
const THRESHOLD: usize = 1;

/// Two input clients, one of them also receiving the sum.
const SUM_OF_THREE: &str = r#"
def main() -> int64:
  var a = ClientStore.take_share(0, 0)
  var b = ClientStore.take_share(1, 0)
  var c = ClientStore.take_share(1, 1)
  var sum = a.add(b).add(c)
  sum.send_to_client(0)
  return sum.open()
"#;

/// No clients at all; the result is only the VM return.
const NO_CLIENTS: &str = "def main() -> int64:\n  var share = Share.from_clear_int(6, 64)\n  var product = share.mul(Share.from_clear_int(7, 64))\n  return product.open()";

/// Three voters with the same shape: one secret bit in and the tally out each.
const VOTING: &str = r#"
def main() -> int64:
  var v0: secret int64 = ClientStore.take_share(0, 0)
  var v1: secret int64 = ClientStore.take_share(1, 0)
  var v2: secret int64 = ClientStore.take_share(2, 0)
  var tally = Share.add(Share.add(v0, v1), v2)
  if Mpc.has_capability("client-output"):
    tally.send_to_client(0)
    tally.send_to_client(1)
    tally.send_to_client(2)
  return Share.open(Share.retag(tally, 64))
"#;

/// Sums one input from each optional client that connected in time.
const SUM_OF_OPTIONAL_CLIENTS: &str = r#"
def main() -> int64:
  var sum: secret int64 = 0
  for i in 0..OptionalClientStore.get_number_clients():
    var value: secret int64 = OptionalClientStore.take_share(i, 0)
    sum = sum + value
  return Share.open(Share.retag(sum, 64))
"#;

/// Two required clients, one input each, and no outputs.
const SUM_OF_TWO: &str = r#"
def main() -> int64:
  var a: secret int64 = ClientStore.take_share(0, 0)
  var b: secret int64 = ClientStore.take_share(1, 0)
  return Share.open(Share.retag(a + b, 64))
"#;

/// Two required clients and the optional clients that connected in time, one input each.
const SUM_OF_REQUIRED_AND_OPTIONAL: &str = r#"
def main() -> int64:
  var sum: secret int64 = ClientStore.take_share(0, 0) + ClientStore.take_share(1, 0)
  for i in 0..OptionalClientStore.get_number_clients():
    var value: secret int64 = OptionalClientStore.take_share(i, 0)
    sum = sum + value
  return Share.open(Share.retag(sum, 64))
"#;

/// A client that only receives.
const OUTPUT_ONLY: &str = "def main() -> int64:\n  var share = Share.from_clear_int(7, 64)\n  MpcOutput.send_to_client(0, [share])\n  return 7";

fn compile(source: &str, backend: MpcBackend) -> Vec<u8> {
    let options = stoffellang::CompilerOptions {
        mpc_backend: backend,
        ..Default::default()
    };
    let compiled = stoffellang::compile(source, "<standing-mesh-e2e>", &options).unwrap();
    let mut bytes = Vec::new();
    stoffellang::convert_to_binary(&compiled)
        .serialize(&mut std::io::Cursor::new(&mut bytes))
        .unwrap();
    bytes
}

fn config(layout: &StandingMeshLayout) -> StandingMeshConfig {
    let mut config = StandingMeshConfig::new(env!("CARGO_BIN_EXE_stoffel"), layout.clone());
    config.parties = PARTIES;
    config.threshold = THRESHOLD;
    config.reservoir_burst_capacity = 4;
    config.startup_timeout = Duration::from_secs(300);
    config
}

fn request(program_id: [u8; 32], inputs: Vec<LocalClientInput>) -> StandingRunRequest {
    StandingRunRequest {
        program_id,
        entry: "main".to_owned(),
        client_inputs: inputs,
        client_output_counts: HashMap::new(),
        timeouts: StandingRunTimeouts::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts a real standing mesh of stoffel run-node processes"]
async fn parallel_executions_share_one_standing_mesh_and_survive_a_restart() {
    let temporary = tempfile::tempdir().unwrap();
    let layout = StandingMeshLayout::new(temporary.path());
    let sum = layout
        .install_program(&compile(SUM_OF_THREE, MpcBackend::HoneyBadger))
        .unwrap();
    let output_only = layout
        .install_program(&compile(OUTPUT_ONLY, MpcBackend::HoneyBadger))
        .unwrap();
    let no_clients = layout
        .install_program(&compile(NO_CLIENTS, MpcBackend::HoneyBadger))
        .unwrap();

    let mut mesh = StandingMesh::start(config(&layout))
        .await
        .expect("start the standing mesh");
    let info = mesh.info().clone();
    assert_eq!(info.client_slots, vec![0, 1]);
    let pids = info.pid;

    // Three executions at once: the same program with different inputs, and
    // another program whose only client receives.
    let (first, second, third) = tokio::join!(
        run_on_standing_mesh(
            &info,
            request(
                sum,
                vec![
                    LocalClientInput::new(0, [1]),
                    LocalClientInput::new(1, [2, 3])
                ]
            )
        ),
        run_on_standing_mesh(
            &info,
            request(
                sum,
                vec![
                    LocalClientInput::new(0, [10]),
                    LocalClientInput::new(1, [20, 30])
                ]
            )
        ),
        run_on_standing_mesh(&info, request(output_only, Vec::new())),
    );
    let first = first.expect("first sum");
    let second = second.expect("second sum");
    let third = third.expect("output-only run");
    assert_ne!(first.execution_id, second.execution_id);
    assert_eq!(first.client_outputs.len(), 1);
    assert_eq!(first.client_outputs[0].client_slot, 0);
    assert_eq!(first.client_outputs[0].values, vec![6]);
    assert_eq!(second.client_outputs[0].values, vec![60]);
    assert_eq!(third.client_outputs[0].values, vec![7]);
    assert_eq!(first.returned_value, "6");
    assert_eq!(second.returned_value, "60");
    assert_eq!(third.returned_value, "7");

    // A program without any client still reports what it returned.
    let clientless = run_on_standing_mesh(&info, request(no_clients, Vec::new()))
        .await
        .expect("client-free run");
    assert!(clientless.client_outputs.is_empty());
    assert_eq!(clientless.returned_value, "42");

    // Bad inputs are refused before anything is admitted.
    let error = run_on_standing_mesh(&info, request(sum, vec![LocalClientInput::new(0, [1])]))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("client slot 1"), "{error}");

    mesh.shutdown().await;

    // A restarted mesh reuses its identities and keeps serving.
    let mut mesh = StandingMesh::start(config(&layout))
        .await
        .expect("restart the standing mesh");
    assert_eq!(mesh.info().pid, pids);
    let again = run_on_standing_mesh(
        mesh.info(),
        request(
            sum,
            vec![
                LocalClientInput::new(0, [4]),
                LocalClientInput::new(1, [5, 6]),
            ],
        ),
    )
    .await
    .expect("sum after restart");
    assert_eq!(again.client_outputs[0].values, vec![15]);
    assert_eq!(again.returned_value, "15");
    mesh.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts a real standing mesh of stoffel run-node processes"]
async fn open_admission_runs_clients_the_mesh_has_never_seen() {
    let temporary = tempfile::tempdir().unwrap();
    let layout = StandingMeshLayout::new(temporary.path());
    let sum = layout
        .install_program(&compile(SUM_OF_THREE, MpcBackend::HoneyBadger))
        .unwrap();
    let output_only = layout
        .install_program(&compile(OUTPUT_ONLY, MpcBackend::HoneyBadger))
        .unwrap();
    let avss_sum = layout
        .install_program(&compile(SUM_OF_THREE, MpcBackend::Avss))
        .unwrap();

    let mut config = config(&layout);
    config.allow_open_admission = true;
    let mut mesh = StandingMesh::start(config)
        .await
        .expect("start the standing mesh");
    let info = mesh.info().clone();
    let inputs =
        |a: i64, b: [i64; 2]| vec![LocalClientInput::new(0, [a]), LocalClientInput::new(1, b)];

    // Every open client gets a fresh certificate that is in no node's catalog and in no
    // admission. Open and pre-registered runs share the mesh at the same time.
    let open = AdmissionPolicyKind::Open;
    let (open_sum, open_output_only, registered_sum) = tokio::join!(
        run_on_standing_mesh_with_admission(&info, request(sum, inputs(1, [2, 3])), open.clone()),
        run_on_standing_mesh_with_admission(&info, request(output_only, Vec::new()), open.clone()),
        run_on_standing_mesh(&info, request(sum, inputs(10, [20, 30]))),
    );
    let open_sum = open_sum.expect("open sum");
    assert_eq!(open_sum.client_outputs.len(), 1);
    assert_eq!(open_sum.client_outputs[0].client_slot, 0);
    assert_eq!(open_sum.client_outputs[0].values, vec![6]);
    assert_eq!(open_sum.returned_value, "6");
    let open_output_only = open_output_only.expect("open output-only run");
    assert_eq!(open_output_only.client_outputs[0].values, vec![7]);
    let registered_sum = registered_sum.expect("pre-registered sum beside the open runs");
    assert_eq!(registered_sum.client_outputs[0].values, vec![60]);

    let avss =
        run_on_standing_mesh_with_admission(&info, request(avss_sum, inputs(4, [5, 6])), open)
            .await
            .expect("open AVSS sum");
    assert_eq!(avss.client_outputs[0].values, vec![15]);
    assert_eq!(avss.returned_value, "15");
    mesh.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts a real standing mesh of stoffel run-node processes"]
async fn open_admission_admits_run_node_clients_with_self_signed_certificates() {
    let temporary = tempfile::tempdir().unwrap();
    let layout = StandingMeshLayout::new(temporary.path());
    let compiled = compile(VOTING, MpcBackend::HoneyBadger);
    let voting = layout.install_program(&compiled).unwrap();
    let program_path = temporary.path().join("voting.stflb");
    std::fs::write(&program_path, &compiled).unwrap();

    let mut config = config(&layout);
    config.allow_open_admission = true;
    let mut mesh = StandingMesh::start(config)
        .await
        .expect("start the standing mesh");
    let info = mesh.info().clone();
    let deadline = UnixSeconds(UnixSeconds::now().0 + 300);
    let (execution_id, _) = info
        .admitter()
        .admit(
            ExecutionRequest {
                direct_inputs: None,
                storage: None,
                optional_clients: None,
                program_hash: voting,
                entry: "main".to_owned(),
                client_slots: ClientSlotTable::new(vec![
                    ClientSlotSpec {
                        input_count: 1,
                        output_count: 1,
                    };
                    3
                ]),
                admission: AdmissionPolicy::Open,
                deadlines: Some(ExecutionDeadlines {
                    association: deadline,
                    input: deadline,
                }),
            },
            StandingRunTimeouts::default().admission,
        )
        .await
        .expect("admit an open voting execution");

    // Three voters with certificates the mesh has never seen. Two take whichever seat is free; one asks for
    // seat 2.
    let servers = info
        .node_rpc
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let voters = [("a", 1, None), ("b", 0, None), ("c", 1, Some(2))];
    let voters = voters.map(|(name, vote, seat): (&str, u8, Option<u8>)| {
        let identity = self_signed_certs::client_cert();
        let cert_path = temporary.path().join(format!("{name}.crt"));
        let key_path = temporary.path().join(format!("{name}.der"));
        std::fs::write(&cert_path, identity.cert.der()).unwrap();
        std::fs::write(&key_path, identity.signing_key.serialize_der()).unwrap();
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_stoffel"));
        command
            .args(["run-node", "--client", "--program"])
            .arg(&program_path)
            .args(["--servers", &servers])
            .args(["--n-parties", &PARTIES.to_string()])
            .args(["--threshold", &THRESHOLD.to_string()])
            .args(["--off-chain-coord", &info.coordinator.to_string()])
            .arg("--coord-cert")
            .arg(layout.coordinator_cert_path())
            .args(["--execution-id", &execution_id.to_string()])
            .arg("--cert")
            .arg(&cert_path)
            .arg("--key")
            .arg(&key_path)
            .args(["--inputs", &vote.to_string()]);
        match seat {
            Some(seat) => command.args(["--client-slot", &seat.to_string()]),
            None => command.args(["--client-slot", "0-1"]),
        };
        tokio::task::spawn_blocking(move || command.output().expect("run stoffel run-node"))
    });
    for voter in voters {
        let output = voter.await.unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "voter failed: {stderr}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.lines().any(|line| line == "outputs: [2]"),
            "every voter receives the tally; stdout: {stdout}\nstderr: {stderr}"
        );
    }
    mesh.shutdown().await;
}

/// Admits an open execution of `program` whose only clients are 5 optional ones with a 10-second
/// window, runs `values.len()` optional clients that send one value each, and returns what every
/// party's VM returned.
async fn sum_optional_clients(
    info: &stoffel::node::StandingMeshInfo,
    layout: &StandingMeshLayout,
    program: [u8; 32],
    program_path: &std::path::Path,
    backend: &str,
    values: &[i64],
    direct: bool,
) -> String {
    let deadline = UnixSeconds(UnixSeconds::now().0 + 300);
    let (execution_id, _) = info
        .admitter()
        .admit(
            ExecutionRequest {
                direct_inputs: direct.then(direct_inputs),
                storage: None,
                optional_clients: Some(OptionalClients {
                    count: NonZeroU32::new(5).unwrap(),
                    input_count: NonZeroU32::new(1).unwrap(),
                    window_seconds: NonZeroU32::new(10).unwrap(),
                }),
                program_hash: program,
                entry: "main".to_owned(),
                client_slots: ClientSlotTable::new(Vec::new()),
                admission: AdmissionPolicy::Open,
                deadlines: Some(ExecutionDeadlines {
                    association: deadline,
                    input: deadline,
                }),
            },
            StandingRunTimeouts::default().admission,
        )
        .await
        .expect("admit an execution with optional clients");

    let servers = info
        .node_rpc
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let identities = tempfile::tempdir().unwrap();
    let clients = values.iter().enumerate().map(|(position, value)| {
        let identity = self_signed_certs::client_cert();
        let cert_path = identities.path().join(format!("{position}.crt"));
        let key_path = identities.path().join(format!("{position}.der"));
        std::fs::write(&cert_path, identity.cert.der()).unwrap();
        std::fs::write(&key_path, identity.signing_key.serialize_der()).unwrap();
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_stoffel"));
        command
            .args(["run-node", "--client", "--program"])
            .arg(program_path)
            .args(["--servers", &servers])
            .args(["--n-parties", &PARTIES.to_string()])
            .args(["--threshold", &THRESHOLD.to_string()])
            .args(["--off-chain-coord", &info.coordinator.to_string()])
            .arg("--coord-cert")
            .arg(layout.coordinator_cert_path())
            .args(["--execution-id", &execution_id.to_string()])
            .arg("--cert")
            .arg(&cert_path)
            .arg("--key")
            .arg(&key_path)
            .args(["--mpc-backend", backend])
            .args(["--optional-slot", "0-4"])
            .args(["--inputs", &value.to_string()]);
        if direct {
            command.args(["--client-transport-servers", &client_listeners(info)]);
        }
        tokio::task::spawn_blocking(move || command.output().expect("run stoffel run-node"))
    });
    for client in clients.collect::<Vec<_>>() {
        let output = client.await.unwrap();
        assert!(
            output.status.success(),
            "optional client failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    party_result(layout, &execution_id.to_string()).await
}

fn direct_inputs() -> DirectInputs {
    DirectInputs {
        grace_period_seconds: NonZeroU32::new(60).unwrap(),
    }
}

fn client_listeners(info: &stoffel::node::StandingMeshInfo) -> String {
    info.node_clients
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The value every party recorded for `execution_id`, once they agree on it.
async fn party_result(layout: &StandingMeshLayout, execution_id: &str) -> String {
    let mut returned = Vec::with_capacity(PARTIES);
    let waiting_until = std::time::Instant::now() + Duration::from_secs(120);
    for party in 0..PARTIES {
        let record = layout.result_dir(party).join(format!("{execution_id}.txt"));
        let error = layout
            .result_dir(party)
            .join(format!("{execution_id}.error"));
        loop {
            if let Ok(error) = std::fs::read_to_string(&error) {
                panic!("party {party} failed: {error}");
            }
            if let Ok(value) = std::fs::read_to_string(&record) {
                returned.push(value);
                break;
            }
            assert!(
                std::time::Instant::now() < waiting_until,
                "party {party} recorded no result"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    assert!(
        returned.iter().all(|value| *value == returned[0]),
        "parties returned different values: {returned:?}"
    );
    returned.swap_remove(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts a real standing mesh of stoffel run-node processes"]
async fn a_sum_takes_the_optional_clients_that_connect_within_their_window() {
    let temporary = tempfile::tempdir().unwrap();
    let layout = StandingMeshLayout::new(temporary.path());
    let compiled = compile(SUM_OF_OPTIONAL_CLIENTS, MpcBackend::HoneyBadger);
    let program = layout.install_program(&compiled).unwrap();
    let program_path = temporary.path().join("optional-sum.stflb");
    std::fs::write(&program_path, &compiled).unwrap();
    let avss_compiled = compile(SUM_OF_OPTIONAL_CLIENTS, MpcBackend::Avss);
    let avss_program = layout.install_program(&avss_compiled).unwrap();
    let avss_program_path = temporary.path().join("optional-sum-avss.stflb");
    std::fs::write(&avss_program_path, &avss_compiled).unwrap();

    let mut config = config(&layout);
    config.allow_open_admission = true;
    let mut mesh = StandingMesh::start(config)
        .await
        .expect("start the standing mesh");
    let info = mesh.info().clone();

    // All five connect: the inputs are collected without waiting out the window.
    let started = std::time::Instant::now();
    let all = sum_optional_clients(
        &info,
        &layout,
        program,
        &program_path,
        "honeybadger",
        &[1, 2, 3, 4, 5],
        false,
    )
    .await;
    assert_eq!(all, "15");
    eprintln!("five of five optional clients took {:?}", started.elapsed());

    // Three of five connect: the parties sum theirs once the 10-second window has closed.
    let started = std::time::Instant::now();
    let some = sum_optional_clients(
        &info,
        &layout,
        program,
        &program_path,
        "honeybadger",
        &[10, 20, 30],
        false,
    )
    .await;
    assert_eq!(some, "60");
    assert!(
        started.elapsed() >= Duration::from_secs(10),
        "the run waited for the window"
    );

    // The same under AVSS, with two of five.
    let avss = sum_optional_clients(
        &info,
        &layout,
        avss_program,
        &avss_program_path,
        "avss",
        &[7, 8],
        false,
    )
    .await;
    assert_eq!(avss, "15");
    mesh.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts a real standing mesh of stoffel run-node processes"]
async fn party_direct_inputs_reach_the_parties_without_passing_the_coordinator() {
    let temporary = tempfile::tempdir().unwrap();
    let layout = StandingMeshLayout::new(temporary.path());
    let compiled = compile(SUM_OF_TWO, MpcBackend::HoneyBadger);
    let sum = layout.install_program(&compiled).unwrap();
    let sum_path = temporary.path().join("sum.stflb");
    std::fs::write(&sum_path, &compiled).unwrap();
    let optional_compiled = compile(SUM_OF_OPTIONAL_CLIENTS, MpcBackend::HoneyBadger);
    let optional = layout.install_program(&optional_compiled).unwrap();
    let optional_path = temporary.path().join("optional-sum.stflb");
    std::fs::write(&optional_path, &optional_compiled).unwrap();
    let avss_compiled = compile(SUM_OF_OPTIONAL_CLIENTS, MpcBackend::Avss);
    let avss = layout.install_program(&avss_compiled).unwrap();
    let avss_path = temporary.path().join("optional-sum-avss.stflb");
    std::fs::write(&avss_path, &avss_compiled).unwrap();

    let mut config = config(&layout);
    config.allow_open_admission = true;
    let mut mesh = StandingMesh::start(config)
        .await
        .expect("start the standing mesh");
    let info = mesh.info().clone();

    // Pre-registered: the clients name no slot and never contact the coordinator.
    let identity = |slot: u64| {
        SpkiDer::from_certificate_der(&std::fs::read(layout.client_cert_path(slot)).unwrap())
            .unwrap()
            .client_identity()
    };
    let (execution_id, _) = info
        .admitter()
        .admit(
            ExecutionRequest {
                direct_inputs: Some(direct_inputs()),
                storage: None,
                optional_clients: None,
                program_hash: sum,
                entry: "main".to_owned(),
                client_slots: ClientSlotTable::new(vec![
                    ClientSlotSpec {
                        input_count: 1,
                        output_count: 0,
                    };
                    2
                ]),
                admission: AdmissionPolicy::PreRegistered {
                    clients: (0..2)
                        .map(|slot| PreRegisteredClient {
                            pool: Default::default(),
                            identity: identity(slot),
                            client_slot: ClientIndex(slot as u32),
                        })
                        .collect(),
                },
                deadlines: None,
            },
            StandingRunTimeouts::default().admission,
        )
        .await
        .expect("admit a pre-registered party-direct execution");
    let servers = info
        .node_rpc
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let clients = [(0u64, 20), (1, 22)].map(|(slot, value)| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_stoffel"));
        command
            .args(["run-node", "--client", "--program"])
            .arg(&sum_path)
            .args(["--servers", &servers])
            .args(["--client-transport-servers", &client_listeners(&info)])
            .args(["--n-parties", &PARTIES.to_string()])
            .args(["--threshold", &THRESHOLD.to_string()])
            .args(["--execution-id", &execution_id.to_string()])
            .arg("--cert")
            .arg(layout.client_cert_path(slot))
            .arg("--key")
            .arg(layout.client_key_path(slot))
            .args(["--inputs", &value.to_string()]);
        tokio::task::spawn_blocking(move || command.output().expect("run stoffel run-node"))
    });
    for client in clients {
        let output = client.await.unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "direct client failed: {stderr}");
        assert!(
            stderr.contains("placed this client in required slot"),
            "the parties told the client its slot: {stderr}"
        );
    }
    assert_eq!(party_result(&layout, &execution_id.to_string()).await, "42");

    // Open, with optional clients: they bind their slots at the coordinator, then send their
    // inputs to the parties. Three of five, under both backends.
    let some = sum_optional_clients(
        &info,
        &layout,
        optional,
        &optional_path,
        "honeybadger",
        &[10, 20, 30],
        true,
    )
    .await;
    assert_eq!(some, "60");
    let avss = sum_optional_clients(&info, &layout, avss, &avss_path, "avss", &[7, 8], true).await;
    assert_eq!(avss, "15");
    mesh.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts a real standing mesh of stoffel run-node processes"]
async fn a_party_direct_client_learns_that_a_missing_required_client_aborted_the_execution() {
    let temporary = tempfile::tempdir().unwrap();
    let layout = StandingMeshLayout::new(temporary.path());
    let compiled = compile(SUM_OF_TWO, MpcBackend::HoneyBadger);
    let sum = layout.install_program(&compiled).unwrap();
    let sum_path = temporary.path().join("sum.stflb");
    std::fs::write(&sum_path, &compiled).unwrap();

    let mut mesh = StandingMesh::start(config(&layout))
        .await
        .expect("start the standing mesh");
    let info = mesh.info().clone();
    let identity = |slot: u64| {
        SpkiDer::from_certificate_der(&std::fs::read(layout.client_cert_path(slot)).unwrap())
            .unwrap()
            .client_identity()
    };
    let (execution_id, _) = info
        .admitter()
        .admit(
            ExecutionRequest {
                direct_inputs: Some(DirectInputs {
                    grace_period_seconds: NonZeroU32::new(5).unwrap(),
                }),
                storage: None,
                optional_clients: None,
                program_hash: sum,
                entry: "main".to_owned(),
                client_slots: ClientSlotTable::new(vec![
                    ClientSlotSpec {
                        input_count: 1,
                        output_count: 0,
                    };
                    2
                ]),
                admission: AdmissionPolicy::PreRegistered {
                    clients: (0..2)
                        .map(|slot| PreRegisteredClient {
                            pool: Default::default(),
                            identity: identity(slot),
                            client_slot: ClientIndex(slot as u32),
                        })
                        .collect(),
                },
                deadlines: None,
            },
            StandingRunTimeouts::default().admission,
        )
        .await
        .expect("admit a pre-registered party-direct execution");
    let servers = info
        .node_rpc
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");

    // Only the client of slot 0 shows up; slot 1's never does.
    let mut client = std::process::Command::new(env!("CARGO_BIN_EXE_stoffel"))
        .args(["run-node", "--client", "--program"])
        .arg(&sum_path)
        .args(["--servers", &servers])
        .args(["--client-transport-servers", &client_listeners(&info)])
        .args(["--n-parties", &PARTIES.to_string()])
        .args(["--threshold", &THRESHOLD.to_string()])
        .args(["--execution-id", &execution_id.to_string()])
        .arg("--cert")
        .arg(layout.client_cert_path(0))
        .arg("--key")
        .arg(layout.client_key_path(0))
        .args(["--inputs", "20"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run stoffel run-node");
    let waiting_until = std::time::Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = client.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > waiting_until {
            client.kill().ok();
            panic!("the client kept waiting after the parties aborted the execution");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut client.stderr.take().unwrap(), &mut stderr).unwrap();
    assert!(!status.success(), "the client succeeded: {stderr}");
    assert!(
        stderr.contains("the parties aborted the execution"),
        "the client said why it stopped: {stderr}"
    );
    mesh.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts a real standing mesh of stoffel run-node processes"]
async fn pre_registered_clients_take_part_with_optional_ones() {
    let temporary = tempfile::tempdir().unwrap();
    let layout = StandingMeshLayout::new(temporary.path());
    let compiled = compile(SUM_OF_REQUIRED_AND_OPTIONAL, MpcBackend::HoneyBadger);
    let program = layout.install_program(&compiled).unwrap();
    let program_path = temporary.path().join("required-and-optional.stflb");
    std::fs::write(&program_path, &compiled).unwrap();

    let mut config = config(&layout);
    // Two required clients and two registered optional ones.
    config.min_clients = 4;
    let mut mesh = StandingMesh::start(config)
        .await
        .expect("start the standing mesh");
    let info = mesh.info().clone();
    let identity = |certificate: u64| {
        SpkiDer::from_certificate_der(&std::fs::read(layout.client_cert_path(certificate)).unwrap())
            .unwrap()
            .client_identity()
    };
    let registered = |certificate: u64, pool: ClientPool, slot: u32| PreRegisteredClient {
        identity: identity(certificate),
        client_slot: ClientIndex(slot),
        pool,
    };
    let deadline = UnixSeconds(UnixSeconds::now().0 + 300);
    let (execution_id, _) = info
        .admitter()
        .admit(
            ExecutionRequest {
                direct_inputs: None,
                storage: None,
                optional_clients: Some(OptionalClients {
                    count: NonZeroU32::new(2).unwrap(),
                    input_count: NonZeroU32::new(1).unwrap(),
                    window_seconds: NonZeroU32::new(10).unwrap(),
                }),
                program_hash: program,
                entry: "main".to_owned(),
                client_slots: ClientSlotTable::new(vec![
                    ClientSlotSpec {
                        input_count: 1,
                        output_count: 0,
                    };
                    2
                ]),
                admission: AdmissionPolicy::PreRegistered {
                    clients: vec![
                        registered(0, ClientPool::Required, 0),
                        registered(1, ClientPool::Required, 1),
                        registered(2, ClientPool::Optional, 0),
                        registered(3, ClientPool::Optional, 1),
                    ],
                },
                deadlines: Some(ExecutionDeadlines {
                    association: deadline,
                    input: deadline,
                }),
            },
            StandingRunTimeouts::default().admission,
        )
        .await
        .expect("admit pre-registered required and optional clients");

    let servers = info
        .node_rpc
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    // Both required clients and one of the two optional ones; the other never connects.
    let clients = [(0u64, 1), (1, 2), (2, 30)].map(|(certificate, value)| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_stoffel"));
        command
            .args(["run-node", "--client", "--program"])
            .arg(&program_path)
            .args(["--servers", &servers])
            .args(["--n-parties", &PARTIES.to_string()])
            .args(["--threshold", &THRESHOLD.to_string()])
            .args(["--off-chain-coord", &info.coordinator.to_string()])
            .arg("--coord-cert")
            .arg(layout.coordinator_cert_path())
            .args(["--execution-id", &execution_id.to_string()])
            .arg("--cert")
            .arg(layout.client_cert_path(certificate))
            .arg("--key")
            .arg(layout.client_key_path(certificate))
            .args(["--inputs", &value.to_string()]);
        tokio::task::spawn_blocking(move || command.output().expect("run stoffel run-node"))
    });
    for client in clients {
        let output = client.await.unwrap();
        assert!(
            output.status.success(),
            "client failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(party_result(&layout, &execution_id.to_string()).await, "33");
    mesh.shutdown().await;
}
