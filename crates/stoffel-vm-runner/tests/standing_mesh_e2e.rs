use std::collections::HashMap;
use std::time::Duration;

use stoffel_vm_runner::{
    run_on_standing_mesh, run_on_standing_mesh_with_admission, LocalClientInput,
    StandingAdmissionModeV1, StandingMesh, StandingMeshConfig, StandingMeshLayout,
    StandingRunRequest, StandingRunTimeouts,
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

/// The deployment's voting program: three voters with the same shape, one secret bit in and
/// the tally out each.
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
    let mut config = StandingMeshConfig::new(env!("CARGO_BIN_EXE_stoffel-run"), layout.clone());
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
#[ignore = "starts a real standing mesh of stoffel-run processes"]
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
#[ignore = "starts a real standing mesh of stoffel-run processes"]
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

    let mut mesh = StandingMesh::start(config(&layout))
        .await
        .expect("start the standing mesh");
    let info = mesh.info().clone();
    let open = StandingAdmissionModeV1::Open;

    // Every client gets a fresh certificate that is in no node's catalog and in no admission;
    // each binds its own slot with the coordinator. An open run and a pre-registered run share
    // the mesh at the same time.
    let (open_sum, open_output_only, registered_sum) = tokio::join!(
        run_on_standing_mesh_with_admission(
            &info,
            request(
                sum,
                vec![
                    LocalClientInput::new(0, [1]),
                    LocalClientInput::new(1, [2, 3])
                ]
            ),
            open,
        ),
        run_on_standing_mesh_with_admission(&info, request(output_only, Vec::new()), open),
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
    );
    let open_sum = open_sum.expect("open sum");
    assert_eq!(open_sum.client_outputs.len(), 1);
    assert_eq!(open_sum.client_outputs[0].client_slot, 0);
    assert_eq!(open_sum.client_outputs[0].values, vec![6]);
    assert_eq!(open_sum.returned_value, "6");
    let open_output_only = open_output_only.expect("open output-only run");
    assert_eq!(open_output_only.client_outputs[0].values, vec![7]);
    assert_eq!(open_output_only.returned_value, "7");
    let registered_sum = registered_sum.expect("pre-registered sum beside the open runs");
    assert_eq!(registered_sum.client_outputs[0].values, vec![60]);

    // The AVSS execution path learns its open roster the same way.
    let avss = run_on_standing_mesh_with_admission(
        &info,
        request(
            avss_sum,
            vec![
                LocalClientInput::new(0, [4]),
                LocalClientInput::new(1, [5, 6]),
            ],
        ),
        open,
    )
    .await
    .expect("open AVSS sum");
    assert_eq!(avss.client_outputs[0].values, vec![15]);
    assert_eq!(avss.returned_value, "15");

    mesh.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts a real standing mesh of stoffel-run processes"]
async fn open_admission_admits_stoffel_run_clients_with_fresh_identities() {
    let temporary = tempfile::tempdir().unwrap();
    let layout = StandingMeshLayout::new(temporary.path());
    let compiled = compile(VOTING, MpcBackend::HoneyBadger);
    let voting = layout.install_program(&compiled).unwrap();
    let program_path = temporary.path().join("voting.stflb");
    std::fs::write(&program_path, &compiled).unwrap();

    let mut mesh = StandingMesh::start(config(&layout))
        .await
        .expect("start the standing mesh");
    let info = mesh.info().clone();
    let admitter = info.admitter();
    let execution_id = admitter
        .admit_open(voting, "main", StandingRunTimeouts::default().admission)
        .await
        .expect("admit an open voting execution");

    // Three `stoffel-run --client --open` voters, as ./vote-native --open runs them: no
    // certificate, no --client-index. Two take whichever seat is free; one asks for seat 2.
    let servers = info
        .node_rpc
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let voters = [(1, None), (0, None), (1, Some(2))].map(|(vote, seat): (u8, Option<u8>)| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_stoffel-run"));
        command
            .args(["--client", "--open", "--program"])
            .arg(&program_path)
            .args(["--servers", &servers])
            .args(["--n-parties", &PARTIES.to_string()])
            .args(["--threshold", &THRESHOLD.to_string()])
            .args(["--off-chain-coord", &info.coordinator.to_string()])
            .args(["--execution-id", &execution_id.to_string()])
            .args(["--inputs", &vote.to_string()]);
        if let Some(seat) = seat {
            command.args(["--client-slot", &seat.to_string()]);
        }
        tokio::task::spawn_blocking(move || command.output().expect("run stoffel-run"))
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

    admitter
        .wait_until_completed(execution_id, Duration::from_secs(300))
        .await
        .expect("the execution completes");
    let returned = std::fs::read_to_string(
        info.layout
            .result_dir(0)
            .join(format!("{execution_id}.txt")),
    )
    .expect("party 0 recorded the VM return");
    assert_eq!(returned.trim(), "2");

    mesh.shutdown().await;
}
