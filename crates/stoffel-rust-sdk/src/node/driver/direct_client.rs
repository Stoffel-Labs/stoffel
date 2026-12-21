//! A client of a party-direct execution: it sends its inputs straight to the parties.
//!
//! The client authenticates each party before it trusts that party with a share: with
//! `--cohort-ca-root` it opens a TLS connection to the party's RPC listener (`--servers`), whose
//! certificate must chain to the cohort root and name the dialed host, and with
//! `--allow-self-signed-cohort` it accepts whichever certificate the party shows. When a
//! coordinator is given, the party's key must also be one of the coordinator's roster. The keys
//! found this way are then the only ones the client accepts on the parties' client-facing QUIC
//! listeners (`--client-transport-servers`), which can check a key but not a certificate chain.
//!
//! The client then says hello to every party and waits for the parties to tell it which slot it
//! holds: they agree first on which clients reached them all (`start_direct_execution`). A
//! pre-registered client therefore never contacts the coordinator. An open client binds a slot
//! at the coordinator first, and dials the parties once the coordinator has frozen the
//! execution's clients. Inputs then go to the parties through the backend's client input
//! protocol; outputs are fetched from the coordinator as for any client.

use super::*;
use stoffel_mpc_coordinator_shared::self_signed_certs::{
    setup_client_with_mode, NODE_LEG_CONNECT_TIMEOUT,
};
use stoffel_vm::net::{avss_protocol_instance_id, honeybadger_protocol_instance_id};
use stoffelmpc_mpc::avss_mpc::{AvssMPCClient, AvssSessionId};
use stoffelmpc_mpc::honeybadger::HoneyBadgerMPCClient;
use stoffelnet::network_utils::PartyId;

/// Everything a party-direct client needs.
pub(super) struct DirectClientArgs {
    pub(super) execution_id: ExecutionId,
    pub(super) backend: MpcBackendKind,
    pub(super) curve: MpcCurveConfig,
    pub(super) n: usize,
    pub(super) t: usize,
    /// The parties' RPC listeners, which authenticate them.
    pub(super) node_rpc: Vec<(String, u16)>,
    /// The parties' client-facing QUIC listeners, which take the inputs.
    pub(super) transport: Vec<SocketAddr>,
    pub(super) trust: CohortTrust,
    pub(super) cert_der: Vec<u8>,
    pub(super) key_der: Vec<u8>,
    /// Given for an open execution, whose slot the client binds there first.
    pub(super) coordinator: Option<CoordinatorEndpoint>,
    /// The slots an open client asks the coordinator for; none for a pre-registered client.
    pub(super) open_slots: Option<(ClientSlotRange, ClientPool)>,
    /// The program, to encode the inputs once the client knows its slot.
    pub(super) manifest: Option<ClientIoManifest>,
    pub(super) inputs: Option<String>,
}

/// How long a client keeps dialing a party that refuses it: a party admits a client only once
/// its execution is registered there, which for an open execution is after the coordinator froze
/// the clients.
const DIRECT_DIAL_PATIENCE: Duration = Duration::from_secs(300);
/// How often a hello is repeated until the party answers it.
const DIRECT_HELLO_RETRY: Duration = Duration::from_secs(2);
/// How many messages, and payload bytes, one party may have deferred while the client waits for
/// the parties' slot and instance answers. An honest party sends only a few protocol messages
/// before those answers; the bound keeps a party that sends more from growing the client's memory.
const MAX_DEFERRED_PER_PARTY_MESSAGES: usize = 1024;
const MAX_DEFERRED_PER_PARTY_BYTES: usize = stoffel_vm::net::MAX_EXECUTION_PAYLOAD_LEN;

pub(super) async fn run_direct_client(args: DirectClientArgs) {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let result = match args.backend {
        MpcBackendKind::HoneyBadger => {
            macro_rules! run {
                ($F:ty, $G:ty) => {
                    run_direct_client_for::<$F, $G>(args).await
                };
            }
            dispatch_hb_curve!(args.curve, run, {
                Err(format!(
                    "curve {} is not supported by the honeybadger backend",
                    args.curve.name()
                ))
            })
        }
        MpcBackendKind::Avss => {
            macro_rules! run {
                ($F:ty, $G:ty) => {
                    run_direct_client_for::<$F, $G>(args).await
                };
            }
            dispatch_avss_curve!(args.curve, run)
        }
    };
    if let Err(error) = result {
        eprintln!("Error: {error}");
        exit(13);
    }
}

async fn run_direct_client_for<F, G>(args: DirectClientArgs) -> Result<(), String>
where
    F: SupportedMpcField,
    G: CurveGroup<ScalarField = F> + PrimeGroup + Send + Sync + 'static,
{
    if args.node_rpc.len() != args.n || args.transport.len() != args.n {
        return Err(format!(
            "a direct client needs one --servers and one --client-transport-servers address per \
             party: {} parties, {} and {} given",
            args.n,
            args.node_rpc.len(),
            args.transport.len()
        ));
    }

    // An open client binds its slot first; the parties admit it once the coordinator froze it.
    let mut roster_pin = ServerPin::Unpinned;
    if let Some(endpoint) = &args.coordinator {
        let mut coord: HbOffChainCoordinator<F> =
            HbOffChainCoordinator::<F>::start_rpc_client_for_execution_with_server_identity(
                &endpoint.host,
                endpoint.port,
                endpoint.pin(),
                endpoint.expected_roster_digest(),
                coordinator_execution_id(args.execution_id),
                args.cert_der.clone(),
                args.key_der.clone(),
                endpoint.trust(),
            )
            .await
            .map_err(|error| format!("connect to the coordinator: {error}"))?;
        roster_pin = ServerPin::roster_node(coord.node_roster());
        if let Some((slots, pool)) = args.open_slots {
            let admission = coord
                .associate_client(AssociationRequest { slots, pool })
                .await
                .map_err(|error| format!("bind a client slot: {error}"))?;
            eprintln!(
                "[client] bound {pool} slot {}; waiting for the coordinator to freeze the clients",
                admission.client_index.0
            );
            coord
                .wait_for_round(Round::MPCExecution)
                .await
                .map_err(|error| format!("wait for the execution to start: {error}"))?;
        }
    } else if args.open_slots.is_some() {
        return Err(
            "--client-slot and --optional-slot bind a slot at the coordinator; give \
             --off-chain-coord, or leave them out for a pre-registered client"
                .to_owned(),
        );
    }

    let party_keys = authenticate_parties(&args, &roster_pin).await?;
    let mut manager = QuicNetworkManager::new();
    manager
        .set_local_certificate_der(args.cert_der.clone(), args.key_der.clone())
        .map_err(|error| format!("install the client certificate: {error}"))?;
    manager.set_allowed_certificate_public_keys(party_keys);
    for (party, address) in args.transport.iter().enumerate() {
        manager.add_node_with_party_id(party, *address);
    }
    let network = Arc::new(tokio::sync::Mutex::new(manager));
    dial_parties(&network, &args.transport).await?;
    let (local_position, scanner_network) = {
        let net = network.lock().await;
        net.assign_party_ids();
        (net.compute_local_party_id().unwrap_or(0), (*net).clone())
    };

    let mux = ExecutionTransportMux::new(4096)
        .map_err(|error| format!("create the client transport: {error}"))?;
    let mut inbox = mux
        .register(args.execution_id)
        .map_err(|error| format!("register the execution transport: {error}"))?;
    let _registration = ExecutionInboxRegistrationGuard::new(mux.clone(), args.execution_id);
    let _scanner = ExecutionConnectionScanner::spawn(
        scanner_network.clone(),
        mux,
        ExecutionScannerScope::Parties,
    )
    .map_err(|error| format!("start the client transport: {error}"))?;
    let (message_tx, mut messages) = mpsc::channel::<DirectClientInboundMessage>(1024);
    tokio::spawn(async move {
        loop {
            let message = tokio::select! {
                message = inbox.party.recv() => message,
                message = inbox.control.recv() => message,
            };
            let Some(message) = message else { break };
            if message_tx
                .send(direct_client_inbound_message(local_position, message))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    let scoped = ExecutionScopedNetwork::for_party(scanner_network, args.execution_id)
        .map_err(|error| format!("scope the client transport: {error}"))?;
    let control = ScopedClientNetworkAdapter {
        inner: scoped
            .clone()
            .with_message_kind(ExecutionMessageKind::Control),
        local_position,
    };

    // Say hello until every party answered, and learn the slot from t + 1 agreeing parties.
    let (pool, slot, pending) =
        await_direct_client_slot(&control, &mut messages, args.n, args.t).await?;
    let pool = match pool {
        DIRECT_CLIENT_REQUIRED => ClientPool::Required,
        DIRECT_CLIENT_OPTIONAL => ClientPool::Optional,
        DIRECT_CLIENT_ABORTED => {
            return Err(
                "the parties aborted the execution: a required client did not reach every party \
                 in time"
                    .to_owned(),
            )
        }
        _ => {
            return Err(
                "the parties left this client out: it did not reach every party in time".to_owned(),
            )
        }
    };
    if let Some((slots, asked)) = args.open_slots {
        if asked != pool || slot < slots.first.0 || slot > slots.last.0 {
            return Err(format!(
                "the parties placed this client in {pool} slot {slot}, outside the {asked} slots \
                 {slots} it asked for"
            ));
        }
    }
    eprintln!("[client] the parties placed this client in {pool} slot {slot}");
    let inputs = match &args.manifest {
        Some(manifest) => {
            let slots = ClientSlotRange {
                first: ClientIndex(slot),
                last: ClientIndex(slot),
            };
            let semantics = client_slot_semantics(manifest, slots, pool)?;
            if pool == ClientPool::Required
                && semantics
                    .outputs
                    .values()
                    .any(|outputs| !outputs.is_empty())
            {
                eprintln!(
                    "[client] {pool} slot {slot} has outputs; fetch them with --outputs-only once \
                     the execution finished"
                );
            }
            encode_manifest_client_inputs(args.inputs.as_deref(), &semantics.inputs)?
        }
        None => args.inputs.clone(),
    }
    .unwrap_or_default();
    if inputs.trim().is_empty() {
        return Err(format!(
            "{pool} slot {slot} takes no inputs from this client"
        ));
    }

    let (instance_id, client_index, pending) =
        await_client_instance(&mut messages, pending, args.n, args.t).await?;
    let (replay_tx, replay) = mpsc::channel::<DirectClientInboundMessage>(1024);
    tokio::spawn(async move {
        for message in pending {
            if replay_tx.send(message).await.is_err() {
                return;
            }
        }
        while let Some(message) = messages.recv().await {
            if replay_tx.send(message).await.is_err() {
                return;
            }
        }
    });
    let protocol = ScopedClientNetworkAdapter {
        inner: scoped,
        local_position,
    };
    match args.backend {
        MpcBackendKind::HoneyBadger => {
            send_hb_direct_inputs::<F>(
                &protocol,
                replay,
                &inputs,
                args.n,
                args.t,
                instance_id,
                client_index,
            )
            .await?
        }
        MpcBackendKind::Avss => {
            send_avss_direct_inputs::<F, G>(
                &protocol,
                replay,
                &inputs,
                args.n,
                args.t,
                instance_id,
                client_index,
            )
            .await?
        }
    }
    eprintln!("[client] {pool} slot {slot}: inputs submitted to the parties");
    Ok(())
}

/// The keys of the parties, read from their RPC listeners: each certificate must pass the
/// cohort trust and, with a coordinator, carry one of the roster's keys.
async fn authenticate_parties(
    args: &DirectClientArgs,
    roster_pin: &ServerPin,
) -> Result<Vec<stoffelnet::network_utils::NodePublicKey>, String> {
    let mut keys = Vec::with_capacity(args.node_rpc.len());
    for (host, port) in &args.node_rpc {
        let connection = tokio::time::timeout(
            NODE_LEG_CONNECT_TIMEOUT,
            setup_client_with_mode(
                host,
                *port,
                args.cert_der.clone(),
                args.key_der.clone(),
                roster_pin,
                args.trust.clone(),
            ),
        )
        .await
        .map_err(|_| format!("party {host}:{port} did not answer in time"))?
        .map_err(|error| format!("authenticate party {host}:{port}: {error}"))?;
        let key = connection.server_spki.as_bytes().to_vec();
        if keys
            .iter()
            .any(|known: &stoffelnet::network_utils::NodePublicKey| known.0 == key)
        {
            return Err(format!(
                "party {host}:{port} answered with another party's key"
            ));
        }
        keys.push(stoffelnet::network_utils::NodePublicKey(key));
    }
    Ok(keys)
}

/// Dial every party's client listener until it keeps the connection: a party closes it until
/// the execution naming this client is registered there.
async fn dial_parties(
    network: &Arc<tokio::sync::Mutex<QuicNetworkManager>>,
    addresses: &[SocketAddr],
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + DIRECT_DIAL_PATIENCE;
    for address in addresses {
        loop {
            let connection = { network.lock().await.connect_as_client(*address).await };
            if let Ok(connection) = connection {
                // A refused connection is closed right after the handshake.
                tokio::time::sleep(Duration::from_millis(300)).await;
                if connection.is_connected().await {
                    break;
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("party {address} did not admit this client"));
            }
            network.lock().await.cleanup_dead_connections().await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    Ok(())
}

/// Send hellos until the parties say which slot this client holds, `(pool, slot)` as at least
/// `t + 1` of them say it, with every other message kept for the input protocol.
async fn await_direct_client_slot(
    control: &ScopedClientNetworkAdapter,
    messages: &mut mpsc::Receiver<DirectClientInboundMessage>,
    n: usize,
    t: usize,
) -> Result<(u8, u32, DeferredMessages), String> {
    let mut answers: BTreeMap<usize, (u8, u32)> = BTreeMap::new();
    let mut pending = DeferredMessages::default();
    let mut retry = tokio::time::interval(DIRECT_HELLO_RETRY);
    let deadline = tokio::time::Instant::now() + DIRECT_DIAL_PATIENCE;
    loop {
        tokio::select! {
            _ = retry.tick() => {
                for party in (0..n).filter(|party| !answers.contains_key(party)) {
                    if let Err(error) = control.send(party, EXECUTION_CLIENT_HELLO_V1).await {
                        eprintln!("[client] hello to party {party} failed: {error}");
                    }
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                return Err(format!(
                    "{} of {n} parties said which slot this client holds",
                    answers.len()
                ));
            }
            message = messages.recv() => {
                let message = message.ok_or("the parties' connections closed")?;
                match decode_direct_client_slot(&message.payload) {
                    Some(answer) if message.sender_id < n => {
                        answers.insert(message.sender_id, answer);
                    }
                    Some(_) => {}
                    None => pending.defer(message, n),
                }
                let mut counts = BTreeMap::new();
                for answer in answers.values() {
                    *counts.entry(*answer).or_insert(0usize) += 1;
                }
                if let Some((&(pool, slot), _)) = counts.iter().find(|(_, count)| **count > t) {
                    return Ok((pool, slot, pending));
                }
            }
        }
    }
}

/// Parses `INST || instance_id (u64 LE) || client protocol index`.
fn decode_client_instance(payload: &[u8]) -> Option<(u64, u8)> {
    (payload.len() == 13 && payload.starts_with(b"INST")).then(|| {
        (
            u64::from_le_bytes(payload[4..12].try_into().expect("8 bytes")),
            payload[12],
        )
    })
}

/// Records `party`'s `INST` and returns the instance more than `t` parties of `0..n` sent.
///
/// Every honest party sends the client the same instance ID and client protocol index, so
/// t + 1 agreeing parties include an honest one. Each party counts once, with the first INST it
/// sent: a party sending a second, different one cannot move its vote.
fn record_client_instance(
    votes: &mut BTreeMap<usize, (u64, u8)>,
    party: usize,
    instance: (u64, u8),
    n: usize,
    t: usize,
) -> Option<(u64, u8)> {
    if party >= n {
        return None;
    }
    votes.entry(party).or_insert(instance);
    let mut counts = BTreeMap::new();
    for vote in votes.values() {
        *counts.entry(*vote).or_insert(0usize) += 1;
    }
    counts
        .into_iter()
        .find(|(_, count)| *count > t)
        .map(|(instance, _)| instance)
}

/// Wait until more than `t` parties sent the same `INST`, so no single party can hand the
/// client a wrong instance or protocol index.
async fn await_client_instance(
    messages: &mut mpsc::Receiver<DirectClientInboundMessage>,
    buffered: DeferredMessages,
    n: usize,
    t: usize,
) -> Result<(u64, u8, Vec<DirectClientInboundMessage>), String> {
    let mut votes = BTreeMap::new();
    let mut pending = DeferredMessages::default();
    let mut agreed = None;
    for message in buffered.into_messages() {
        match decode_client_instance(&message.payload) {
            Some(instance) => {
                if let Some(instance) =
                    record_client_instance(&mut votes, message.sender_id, instance, n, t)
                {
                    agreed.get_or_insert(instance);
                }
            }
            None => pending.defer(message, n),
        }
    }
    if let Some((id, index)) = agreed {
        return Ok((id, index, pending.into_messages()));
    }
    let deadline = tokio::time::Instant::now() + honeybadger_protocol_timeout();
    loop {
        let message = tokio::time::timeout_at(deadline, messages.recv())
            .await
            .map_err(|_| {
                format!(
                    "{} of {n} parties started an input protocol with this client, and no {} \
                     of them agreed on it",
                    votes.len(),
                    t + 1
                )
            })?
            .ok_or("the parties' connections closed")?;
        if let Some(instance) = decode_client_instance(&message.payload) {
            if let Some((id, index)) =
                record_client_instance(&mut votes, message.sender_id, instance, n, t)
            {
                return Ok((id, index, pending.into_messages()));
            }
        } else if decode_direct_client_slot(&message.payload).is_none() {
            pending.defer(message, n);
        }
    }
}

fn check_topology(n: usize, t: usize) -> Result<(), String> {
    if n < 3 * t + 1 {
        return Err(format!(
            "invalid client input topology: n={n}, t={t}; requires n >= 3t + 1"
        ));
    }
    Ok(())
}

async fn send_hb_direct_inputs<F: SupportedMpcField>(
    network: &ScopedClientNetworkAdapter,
    mut messages: mpsc::Receiver<DirectClientInboundMessage>,
    inputs: &str,
    n: usize,
    t: usize,
    instance_id: u64,
    client_index: u8,
) -> Result<(), String> {
    check_topology(n, t)?;
    let mut client = HoneyBadgerMPCClient::<F, Avid<HbSessionId>>::new(
        client_index as usize,
        n,
        t,
        honeybadger_protocol_instance_id(instance_id),
        parse_inputs_as_field::<F>(inputs),
        0,
    )
    .map_err(|error| format!("create the HoneyBadger input client: {error:?}"))?;
    let network = Arc::new(network.clone());
    let mut stored = HashSet::new();
    let deadline = tokio::time::Instant::now() + honeybadger_protocol_timeout();
    while let Some(mut message) = tokio::time::timeout_at(deadline, messages.recv())
        .await
        .map_err(|_| "the parties did not store the inputs in time".to_owned())?
    {
        let sender = message.sender_id;
        let payload = std::mem::take(&mut message.payload);
        if payload == DIRECT_CLIENT_INPUTS_STORED_V1 {
            if sender < n {
                stored.insert(sender);
            }
            if stored.len() > t {
                return Ok(());
            }
            continue;
        }
        if payload.starts_with(b"INST") || decode_direct_client_slot(&payload).is_some() {
            continue;
        }
        if let Err(error) = client.process(sender, payload, network.clone()).await {
            eprintln!("[client] message from party {sender}: {error:?}");
        }
    }
    Err("the parties' connections closed before they stored the inputs".to_owned())
}

async fn send_avss_direct_inputs<F, G>(
    network: &ScopedClientNetworkAdapter,
    mut messages: mpsc::Receiver<DirectClientInboundMessage>,
    inputs: &str,
    n: usize,
    t: usize,
    instance_id: u64,
    client_index: u8,
) -> Result<(), String>
where
    F: SupportedMpcField,
    G: CurveGroup<ScalarField = F>,
{
    check_topology(n, t)?;
    let mut client = AvssMPCClient::<F, Avid<AvssSessionId>, G>::new(
        client_index as usize,
        n,
        t,
        avss_protocol_instance_id(instance_id),
        parse_inputs_as_field::<F>(inputs),
        0,
    )
    .map_err(|error| format!("create the AVSS input client: {error:?}"))?;
    let network = Arc::new(network.clone());
    let mut stored = HashSet::new();
    let deadline = tokio::time::Instant::now() + honeybadger_protocol_timeout();
    while let Some(mut message) = tokio::time::timeout_at(deadline, messages.recv())
        .await
        .map_err(|_| "the parties did not store the inputs in time".to_owned())?
    {
        let sender = message.sender_id;
        let payload = std::mem::take(&mut message.payload);
        if payload == DIRECT_CLIENT_INPUTS_STORED_V1 {
            if sender < n {
                stored.insert(sender);
            }
            if stored.len() > t {
                return Ok(());
            }
            continue;
        }
        if payload.starts_with(b"INST") || decode_direct_client_slot(&payload).is_some() {
            continue;
        }
        if let Err(error) = client.process(sender, payload, network.clone()).await {
            eprintln!("[client] message from party {sender}: {error:?}");
        }
    }
    Err("the parties' connections closed before they stored the inputs".to_owned())
}

/// A message from a party, with the party's protocol ID.
pub(super) struct DirectClientInboundMessage {
    sender_id: usize,
    payload: Vec<u8>,
    /// The transport message the payload came in, kept for its ingress lease: the execution's
    /// transport budget counts the payload until this is dropped. `None` once the message is
    /// deferred, where [`DeferredMessages`] bounds it instead.
    lease: Option<ExecutionInboundMessage>,
}

/// Messages a client keeps for its input protocol while it waits for the parties' slot and
/// instance answers.
///
/// Deferring a message gives back its transport lease. The execution's transport budget is
/// shared by all parties, so leases kept here would let one party's messages fill it and the
/// honest parties' answers, which need room in the same budget, would be dropped. Each party
/// instead gets its own bound here, and a party that sends more loses only its own messages.
#[derive(Default)]
pub(super) struct DeferredMessages {
    messages: Vec<DirectClientInboundMessage>,
    per_party: HashMap<usize, (usize, usize)>,
    warned: HashSet<usize>,
}

impl DeferredMessages {
    fn defer(&mut self, mut message: DirectClientInboundMessage, n: usize) {
        message.lease = None;
        if message.sender_id >= n {
            return;
        }
        let (count, bytes) = self.per_party.entry(message.sender_id).or_default();
        if *count >= MAX_DEFERRED_PER_PARTY_MESSAGES
            || message.payload.len() > MAX_DEFERRED_PER_PARTY_BYTES - *bytes
        {
            if self.warned.insert(message.sender_id) {
                eprintln!(
                    "[client] party {} sent more messages before its handshake answers than a \
                     client keeps; dropping the rest",
                    message.sender_id
                );
            }
            return;
        }
        *count += 1;
        *bytes += message.payload.len();
        self.messages.push(message);
    }

    fn into_messages(self) -> Vec<DirectClientInboundMessage> {
        self.messages
    }
}

/// The client's own certificate sorts among the parties', so the transport numbers the parties
/// around it; the protocol numbers them `0..n`.
fn direct_client_inbound_message(
    local_position: usize,
    mut message: ExecutionInboundMessage,
) -> DirectClientInboundMessage {
    let sender_id = match message.source {
        ExecutionTransportSource::Party(id) if id > local_position => id - 1,
        ExecutionTransportSource::Party(id) => id,
        ExecutionTransportSource::Client(id) => id,
    };
    DirectClientInboundMessage {
        sender_id,
        payload: std::mem::take(&mut message.payload),
        lease: Some(message),
    }
}

fn client_transport_recipient(recipient: PartyId, local_position: usize) -> Option<PartyId> {
    if recipient >= local_position {
        recipient.checked_add(1)
    } else {
        Some(recipient)
    }
}

/// The client's view of the parties, numbered `0..n` as the protocol numbers them.
#[derive(Clone)]
struct ScopedClientNetworkAdapter {
    inner: ExecutionScopedNetwork,
    local_position: usize,
}

#[async_trait::async_trait]
impl Network for ScopedClientNetworkAdapter {
    type NodeType = <ExecutionScopedNetwork as Network>::NodeType;
    type NetworkConfig = <ExecutionScopedNetwork as Network>::NetworkConfig;

    async fn send(&self, recipient: PartyId, message: &[u8]) -> Result<usize, NetworkError> {
        let mapped = client_transport_recipient(recipient, self.local_position)
            .ok_or(NetworkError::PartyNotFound(recipient))?;
        self.inner.send(mapped, message).await
    }

    async fn broadcast(&self, message: &[u8]) -> Result<usize, NetworkError> {
        let mut total = 0usize;
        for party in 0..self.party_count() {
            total = total.saturating_add(self.send(party, message).await?);
        }
        Ok(total)
    }

    fn parties(&self) -> Vec<&Self::NodeType> {
        self.inner.parties()
    }

    fn parties_mut(&mut self) -> Vec<&mut Self::NodeType> {
        self.inner.parties_mut()
    }

    fn config(&self) -> &Self::NetworkConfig {
        self.inner.config()
    }

    fn node(&self, id: PartyId) -> Option<&Self::NodeType> {
        self.inner.node(id)
    }

    fn node_mut(&mut self, id: PartyId) -> Option<&mut Self::NodeType> {
        self.inner.node_mut(id)
    }

    async fn send_to_client(
        &self,
        client: ClientId,
        message: &[u8],
    ) -> Result<usize, NetworkError> {
        self.inner.send_to_client(client, message).await
    }

    fn clients(&self) -> Vec<ClientId> {
        self.inner.clients()
    }

    fn is_client_connected(&self, client: ClientId) -> bool {
        self.inner.is_client_connected(client)
    }

    fn local_party_id(&self) -> PartyId {
        self.inner.local_party_id()
    }

    fn party_count(&self) -> usize {
        self.inner.party_count().saturating_sub(1)
    }

    fn verified_ordering(&self) -> Option<stoffelnet::network_utils::VerifiedOrdering> {
        self.inner.verified_ordering()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stoffel_vm::net::{encode_execution_frame, ExecutionIngressLimits};

    fn inst(id: u64, index: u8) -> Vec<u8> {
        let mut payload = b"INST".to_vec();
        payload.extend_from_slice(&id.to_le_bytes());
        payload.push(index);
        payload
    }

    #[test]
    fn an_aborted_execution_is_a_slot_answer_the_client_understands() {
        let message = encode_direct_client_slot(DIRECT_CLIENT_ABORTED, 0);
        assert_eq!(
            decode_direct_client_slot(&message),
            Some((DIRECT_CLIENT_ABORTED, 0))
        );
        // Unknown pools are still not slot answers.
        let unknown = encode_direct_client_slot(DIRECT_CLIENT_ABORTED + 1, 0);
        assert_eq!(decode_direct_client_slot(&unknown), None);
    }

    #[test]
    fn an_instance_needs_more_than_t_agreeing_parties() {
        let (n, t) = (5, 1);
        let honest = decode_client_instance(&inst(7, 5)).unwrap();
        let forged = decode_client_instance(&inst(7, 6)).unwrap();
        let mut votes = BTreeMap::new();
        // A Byzantine party that is first does not decide the instance.
        assert_eq!(record_client_instance(&mut votes, 4, forged, n, t), None);
        assert_eq!(record_client_instance(&mut votes, 0, honest, n, t), None);
        assert_eq!(
            record_client_instance(&mut votes, 1, honest, n, t),
            Some(honest)
        );
    }

    #[test]
    fn a_party_votes_once_and_parties_outside_the_roster_not_at_all() {
        let (n, t) = (5, 1);
        let honest = decode_client_instance(&inst(9, 0)).unwrap();
        let forged = decode_client_instance(&inst(9, 3)).unwrap();
        let mut votes = BTreeMap::new();
        // Repeating its INST does not give one party a quorum.
        assert_eq!(record_client_instance(&mut votes, 2, forged, n, t), None);
        assert_eq!(record_client_instance(&mut votes, 2, forged, n, t), None);
        // Neither does an out-of-roster sender, and a party cannot change its vote.
        assert_eq!(record_client_instance(&mut votes, 5, forged, n, t), None);
        assert_eq!(record_client_instance(&mut votes, 0, honest, n, t), None);
        assert_eq!(record_client_instance(&mut votes, 0, forged, n, t), None);
        assert_eq!(
            record_client_instance(&mut votes, 1, honest, n, t),
            Some(honest)
        );
    }

    #[test]
    fn malformed_instances_are_not_instances() {
        assert_eq!(decode_client_instance(b"INST"), None);
        let mut long = inst(1, 1);
        long.push(0);
        assert_eq!(decode_client_instance(&long), None);
        assert_eq!(decode_client_instance(&inst(1, 2)), Some((1, 2)));
    }

    /// Veria #342: one party floods the client during the handshake. Its deferred messages must
    /// not hold the execution's transport budget, so the honest parties' answers still get in,
    /// and the client keeps only a bounded number of the flood's messages.
    #[test]
    fn a_flooding_party_cannot_starve_the_handshake_answers() {
        let execution_id = ExecutionId::from_bytes([7; 32]);
        let budget = 64 * 1024;
        let mux = ExecutionTransportMux::new_with_limits(ExecutionIngressLimits {
            inbox_capacity: 64,
            execution_byte_capacity: budget,
            global_byte_capacity: budget,
        })
        .unwrap();
        let mut inbox = mux.register(execution_id).unwrap();
        let (n, local_position) = (4, 4);
        let mut deferred = DeferredMessages::default();
        let junk = vec![0xab; 16 * 1024];
        let flood = MAX_DEFERRED_PER_PARTY_BYTES / junk.len() + 16;
        assert!(flood * junk.len() > 100 * budget);
        for _ in 0..flood {
            let frame =
                encode_execution_frame(execution_id, ExecutionMessageKind::Mpc, &junk).unwrap();
            mux.route_party_frame(0, &frame)
                .expect("the flood's deferred messages gave their budget back");
            let message = inbox.party.try_recv().unwrap();
            deferred.defer(direct_client_inbound_message(local_position, message), n);
        }

        let honest =
            encode_execution_frame(execution_id, ExecutionMessageKind::Mpc, b"share").unwrap();
        mux.route_party_frame(1, &honest)
            .expect("an honest party's message still fits in the budget");
        let message = inbox.party.try_recv().unwrap();
        deferred.defer(direct_client_inbound_message(local_position, message), n);

        let messages = deferred.into_messages();
        let flooded: usize = messages
            .iter()
            .filter(|message| message.sender_id == 0)
            .map(|message| message.payload.len())
            .sum();
        assert!(flooded <= MAX_DEFERRED_PER_PARTY_BYTES);
        assert!(flooded > MAX_DEFERRED_PER_PARTY_BYTES - junk.len());
        assert!(messages.iter().all(|message| message.lease.is_none()));
        let last = messages.last().unwrap();
        assert_eq!(
            (last.sender_id, last.payload.as_slice()),
            (1, b"share".as_slice())
        );
    }

    #[test]
    fn a_party_has_a_message_bound_as_well_as_a_byte_bound() {
        let mut deferred = DeferredMessages::default();
        let message = |sender_id| DirectClientInboundMessage {
            sender_id,
            payload: vec![1],
            lease: None,
        };
        for _ in 0..MAX_DEFERRED_PER_PARTY_MESSAGES + 10 {
            deferred.defer(message(2), 4);
        }
        deferred.defer(message(3), 4);
        deferred.defer(message(9), 4);
        let messages = deferred.into_messages();
        assert_eq!(messages.len(), MAX_DEFERRED_PER_PARTY_MESSAGES + 1);
        assert_eq!(messages.last().unwrap().sender_id, 3);
    }
}
