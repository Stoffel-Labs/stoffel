use std::collections::HashMap;
use std::num::NonZeroU32;
use std::time::Duration;

use stoffel_vm::net::session::ExecutionId;
use stoffel_vm_runner::{
    run_on_standing_mesh, AdmitTimeouts, LocalClientInput, StandingClientAdmissionV1,
    StandingInputProgressV1, StandingMesh, StandingMeshConfig, StandingMeshInfo,
    StandingMeshLayout, StandingRunRequest, StandingRunTimeouts,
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

/// A client that only receives.
const OUTPUT_ONLY: &str = "def main() -> int64:\n  var share = Share.from_clear_int(7, 64)\n  MpcOutput.send_to_client(0, [share])\n  return 7";

const SUM_PRESENT_CLIENTS: &str = r#"
def main() -> int64:
  var count = ClientStore.get_number_clients()
  if count == 0:
    return 0
  var sum = ClientStore.take_share(0, 0)
  var client = 1
  while client < count:
    sum = sum.add(ClientStore.take_share(client, 0))
    client = client + 1
  return sum.open()
"#;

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
    for party in 0..PARTIES {
        let progress =
            StandingInputProgressV1::read(&layout.control_dir(party), party, first.execution_id)
                .unwrap()
                .unwrap();
        assert_eq!(progress.submitted_client_slots, vec![0, 1]);
    }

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

async fn send_direct_input(
    info: &StandingMeshInfo,
    execution_id: ExecutionId,
    backend: &str,
    slot: u64,
    input: i64,
) {
    let servers = info
        .node_mesh
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_stoffel-run"));
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        command
            .kill_on_drop(true)
            .args(["--client", "--raw-client-io", "--outputs", "0"])
            .arg("--execution-id")
            .arg(execution_id.to_string())
            .arg("--mpc-backend")
            .arg(backend)
            .arg("--n-parties")
            .arg(info.parties.to_string())
            .arg("--threshold")
            .arg(info.threshold.to_string())
            .arg("--servers")
            .arg(servers)
            .arg("--cert")
            .arg(info.layout.client_cert_path(slot))
            .arg("--key")
            .arg(info.layout.client_key_path(slot))
            .arg("--inputs")
            .arg(input.to_string())
            .output(),
    )
    .await
    .expect("client protocol timed out")
    .unwrap();
    assert!(
        output.status.success(),
        "client {slot}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts a real standing mesh of stoffel-run processes"]
async fn party_direct_uses_only_connected_clients_and_reports_submissions() {
    let temporary = tempfile::tempdir().unwrap();
    let layout = StandingMeshLayout::new(temporary.path());
    let programs = [
        (MpcBackend::HoneyBadger, "honeybadger"),
        (MpcBackend::Avss, "avss"),
    ]
    .map(|(backend, name)| {
        let id = layout
            .install_program(&compile(SUM_PRESENT_CLIENTS, backend))
            .unwrap();
        (id, name)
    });
    let mut config = config(&layout);
    config.min_clients = 2;
    config.allow_dynamic_preprocessing = true;
    let mut mesh = StandingMesh::start(config)
        .await
        .expect("start direct-input mesh");
    let info = mesh.info();
    let admitter = info.admitter();
    let roster = (0..2)
        .map(|slot| StandingClientAdmissionV1 {
            certificate: format!("client{slot}.crt"),
            manifest_slot: slot,
        })
        .collect::<Vec<_>>();
    for (program_id, backend) in programs {
        for (present, expected) in [
            (vec![(0, 5), (1, 7)], "12"),
            (vec![(1, 9)], "9"),
            (vec![], "0"),
        ] {
            let execution = admitter
                .admit_direct(
                    program_id,
                    "main",
                    roster.clone(),
                    AdmitTimeouts::default(),
                    NonZeroU32::new(3).unwrap(),
                )
                .await
                .unwrap();
            futures::future::join_all(
                present
                    .iter()
                    .map(|&(slot, input)| send_direct_input(info, execution, backend, slot, input)),
            )
            .await;
            if let Err(error) = admitter
                .wait_until_completed(execution, Duration::from_secs(20))
                .await
            {
                for party in 0..PARTIES {
                    eprintln!(
                        "party {party}: {}",
                        std::fs::read_to_string(layout.node_log(party)).unwrap_or_default()
                    );
                }
                panic!("{backend} direct execution {execution}: {error}");
            }
            let expected_slots = present
                .iter()
                .map(|&(slot, _)| slot as usize)
                .collect::<Vec<_>>();
            for party in 0..PARTIES {
                let progress =
                    StandingInputProgressV1::read(&layout.control_dir(party), party, execution)
                        .unwrap()
                        .expect("progress event");
                assert_eq!(progress.submitted_client_slots, expected_slots);
                let result = std::fs::read_to_string(
                    layout.result_dir(party).join(format!("{execution}.txt")),
                )
                .unwrap();
                assert_eq!(
                    result, expected,
                    "{backend} party {party} execution {execution}"
                );
            }
        }
    }
    mesh.shutdown().await;
}
