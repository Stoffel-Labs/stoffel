//! A deployment whose certificates come from a cohort CA: every process is given the CA root,
//! dials the coordinator and the nodes by DNS name, and refuses peers the CA did not certify.

use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use stoffel_mpc_coordinator_off_chain::{
    tests::fake_coord::{
        HoneyBadgerCoordinatorConnection, HoneyBadgerCoordinatorRPCServerSharedBase,
    },
    OffChainCoordinatorServer,
};
use stoffel_mpc_coordinator_shared::rpc::RpcServerLimits;
use stoffel_mpc_coordinator_shared::self_signed_certs::{parse_ca_root, CohortTrust};
use stoffel_mpc_coordinator_shared::{NodeCertificateDer, NodeRoster, SpkiDer};

const PARTIES: usize = 5;

/// One client with two inputs that receives their sum.
const SUM: &str = r#"
def main() -> int64:
  var a = ClientStore.take_share(0, 0)
  var b = ClientStore.take_share(0, 1)
  var sum = a.add(b)
  sum.send_to_client(0)
  return sum.open()
"#;

struct Ca {
    root: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
}

/// A certificate and its key, on disk.
struct Identity {
    cert_path: PathBuf,
    key_path: PathBuf,
    cert: Vec<u8>,
    key: Vec<u8>,
}

impl Ca {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        Self {
            root: params.self_signed(&key).unwrap().der().to_vec(),
            issuer: Issuer::new(params, key),
        }
    }

    fn issue(&self, directory: &Path, name: &str, dns_name: &str) -> Identity {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![dns_name.to_owned()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        let identity = Identity {
            cert_path: directory.join(format!("{name}.crt")),
            key_path: directory.join(format!("{name}.der")),
            cert: cert.der().to_vec(),
            key: key.serialize_der(),
        };
        std::fs::write(&identity.cert_path, &identity.cert).unwrap();
        std::fs::write(&identity.key_path, &identity.key).unwrap();
        identity
    }
}

struct Party(Child);

impl Drop for Party {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn udp_port() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap().port()
}

async fn output(mut command: Command) -> Output {
    tokio::task::spawn_blocking(move || command.output().expect("run stoffel"))
        .await
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "starts five real stoffel run-node processes"]
async fn a_cohort_ca_authenticates_every_process_in_both_directions() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let temporary = tempfile::tempdir().unwrap();
    let dir = temporary.path();
    let ca = Ca::new();
    let root_path = dir.join("root.der");
    std::fs::write(&root_path, &ca.root).unwrap();
    let other_ca = Ca::new();
    let other_root_path = dir.join("other-root.der");
    std::fs::write(&other_root_path, &other_ca.root).unwrap();

    let coordinator = ca.issue(dir, "coordinator", "localhost");
    let operator = ca.issue(dir, "operator", "operator");
    let client = ca.issue(dir, "client", "client");
    let nodes = (0..PARTIES)
        .map(|party| ca.issue(dir, &format!("node{party}"), "localhost"))
        .collect::<Vec<_>>();

    let compiled = stoffellang::compile(SUM, "<cohort-ca-e2e>", &Default::default()).unwrap();
    let mut bytes = Vec::new();
    stoffellang::convert_to_binary(&compiled)
        .serialize(&mut std::io::Cursor::new(&mut bytes))
        .unwrap();
    let program = dir.join("sum.stflb");
    std::fs::write(&program, &bytes).unwrap();

    let spki = |cert: &[u8]| SpkiDer::from_certificate_der(cert).unwrap();
    let roster = NodeRoster::new(
        1,
        nodes
            .iter()
            .map(|node| NodeCertificateDer::from_der(node.cert.clone()))
            .collect(),
    )
    .unwrap();
    // An operator by key whose certificate another CA issued.
    let foreign_operator = other_ca.issue(dir, "foreign-operator", "operator");
    let shared = HoneyBadgerCoordinatorRPCServerSharedBase::new(roster, spki(&coordinator.cert))
        .with_operators(vec![
            spki(&operator.cert).client_identity(),
            spki(&foreign_operator.cert).client_identity(),
        ]);
    let coordinator_port = tcp_port();
    let server =
        OffChainCoordinatorServer::<HoneyBadgerCoordinatorConnection>::start_coord_with_client_identity(
            shared,
            "127.0.0.1",
            coordinator_port,
            coordinator.cert.clone(),
            coordinator.key.clone(),
            RpcServerLimits::default(),
            CohortTrust::PinnedRoot(parse_ca_root(&ca.root).unwrap()),
        )
        .await
        .unwrap();
    let by_name = format!("localhost:{coordinator_port}");

    let submit = |address: &str, operator: &Identity, root: &Path| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_stoffel"));
        command
            .args(["coord-ctl", "submit", "--coordinator", address])
            .arg("--coord-cert")
            .arg(&coordinator.cert_path)
            .arg("--cohort-ca-root")
            .arg(root)
            .arg("--cert")
            .arg(&operator.cert_path)
            .arg("--key")
            .arg(&operator.key_path)
            .arg("--program-file")
            .arg(&program)
            .args(["--client-slots", "2:1"])
            .arg("--client")
            .arg(format!("0={}", client.cert_path.display()));
        command
    };
    // The coordinator is known only by the name in its certificate...
    let refused = output(submit(
        &format!("127.0.0.1:{coordinator_port}"),
        &operator,
        &root_path,
    ))
    .await;
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("is an IP address"));
    // ...its certificate must come from the given CA, although its key is the pinned one...
    let refused = output(submit(&by_name, &operator, &other_root_path)).await;
    assert!(!refused.status.success(), "accepted another CA's server");
    // ...and so must its callers', although this one's key is an operator's.
    let refused = output(submit(&by_name, &foreign_operator, &root_path)).await;
    assert!(!refused.status.success(), "accepted another CA's operator");

    let mesh_ports = (0..PARTIES).map(|_| udp_port()).collect::<Vec<_>>();
    let rpc_ports = (0..PARTIES).map(|_| tcp_port()).collect::<Vec<_>>();
    let log = |party: usize| dir.join(format!("party{party}.log"));
    let mut parties = (0..PARTIES)
        .map(|party| {
            let peers = (0..PARTIES)
                .filter(|peer| *peer != party)
                .map(|peer| format!("127.0.0.1:{}", mesh_ports[peer]))
                .collect::<Vec<_>>()
                .join(",");
            let log = std::fs::File::create(log(party)).unwrap();
            // The piped stdin stays open with the child: a party exits when it closes.
            let child = Command::new(env!("CARGO_BIN_EXE_stoffel"))
                .arg("run-node")
                .arg(&program)
                .arg("main")
                .args(["--party-id", &party.to_string(), "--peers", &peers])
                .args(["--bind", &format!("127.0.0.1:{}", mesh_ports[party])])
                .args(["--n-parties", "5", "--threshold", "1"])
                .args(["--off-chain-coord", &by_name])
                .arg("--coord-cert")
                .arg(&coordinator.cert_path)
                .arg("--cohort-ca-root")
                .arg(&root_path)
                .args(["--rpc-bind", &format!("127.0.0.1:{}", rpc_ports[party])])
                .arg("--cert")
                .arg(&nodes[party].cert_path)
                .arg("--key")
                .arg(&nodes[party].key_path)
                .arg("--expected-clients")
                .arg(&client.cert_path)
                .args(["--wait-for-clients", "1", "--client-input-count", "2"])
                .stdin(Stdio::piped())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap();
            Party(child)
        })
        .collect::<Vec<_>>();

    let submitted = output(submit(&by_name, &operator, &root_path)).await;
    assert!(submitted.status.success(), "{}", stderr(&submitted));
    let stdout = String::from_utf8_lossy(&submitted.stdout).into_owned();
    let execution_id = stdout.split_whitespace().next().unwrap().to_owned();

    let servers = rpc_ports
        .iter()
        .map(|port| format!("localhost:{port}"))
        .collect::<Vec<_>>()
        .join(",");
    let mut command = Command::new(env!("CARGO_BIN_EXE_stoffel"));
    command
        .args(["run-node", "--client", "--program"])
        .arg(&program)
        .args(["--client-slot", "0", "--inputs", "20,22"])
        .args(["--servers", &servers])
        .args(["--n-parties", "5", "--threshold", "1"])
        .args(["--off-chain-coord", &by_name])
        .arg("--coord-cert")
        .arg(&coordinator.cert_path)
        .arg("--cohort-ca-root")
        .arg(&root_path)
        .args(["--execution-id", &execution_id])
        .arg("--cert")
        .arg(&client.cert_path)
        .arg("--key")
        .arg(&client.key_path);
    let result = tokio::time::timeout(std::time::Duration::from_secs(180), output(command)).await;
    let logs = || {
        (0..PARTIES)
            .map(|party| {
                let text = std::fs::read_to_string(log(party)).unwrap();
                let tail = text.lines().rev().take(8).collect::<Vec<_>>();
                format!("party {party}: {tail:#?}")
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let result = result.unwrap_or_else(|_| panic!("the client timed out\n{}", logs()));
    assert!(
        result.status.success(),
        "client failed: {}\n{}",
        stderr(&result),
        logs()
    );
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        stdout.lines().any(|line| line == "outputs: [42]"),
        "{stdout}"
    );
    for party in &mut parties {
        let _ = party.0.kill();
    }
    server.shutdown().await;
}
