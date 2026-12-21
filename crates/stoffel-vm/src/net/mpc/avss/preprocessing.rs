use super::{AvssExecutionNetwork, AvssMpcEngine, AvssMpcNode, AvssNodeLease, AvssSessionId};
use crate::net::curve::SupportedMpcField;
use crate::storage::preproc::{
    self, agree_standing_preproc_plan_for_party, apply_standing_preproc_plan,
    standing_preproc_snapshot, OwnedPreprocBundle, PoolAvailability, PreprocKey, PreprocKeyScope,
};
pub use crate::storage::preproc::{
    agree_standing_preproc_plan, StandingPreprocAction, StandingPreprocPlan,
    StandingPreprocSnapshot,
};
use ark_ec::CurveGroup;
use ark_std::rand::SeedableRng;
use stoffelmpc_mpc::avss_mpc::AvssMPCNodePreprocMaterial;
use stoffelmpc_mpc::common::rbc::rbc::Avid;
use stoffelmpc_mpc::common::share::avss::MAX_DEAL_BATCH;
use stoffelmpc_mpc::common::share::feldman::FeldmanShamirShare;
use stoffelmpc_mpc::common::PreprocessingMPCProtocol;

fn ensure_decoded_count(label: &str, actual: usize, expected: u32) -> Result<(), String> {
    let expected = usize::try_from(expected)
        .map_err(|_| format!("{label} expected count exceeds usize::MAX"))?;
    if actual != expected {
        return Err(format!(
            "{label} decoded {actual} items, expected {expected}"
        ));
    }
    Ok(())
}

impl<F, G> AvssMpcEngine<F, G>
where
    F: SupportedMpcField,
    G: CurveGroup<ScalarField = F> + Send + Sync + 'static,
{
    /// Run cooperative preprocessing to generate random shares and Beaver triples.
    ///
    /// A persistent store uses a party-agreed inventory and destructively
    /// allocates fresh material before execution.
    ///
    /// This clones the inner node so that preprocessing can run concurrently
    /// with the message processing loop (which also needs the node lock for
    /// `process()`). Both clones share `Arc<Mutex<>>` internal state
    /// (preprocessing_material, shares) so results are visible to either.
    pub async fn preprocess(&self) -> Result<(), String> {
        if self.is_standing() {
            return self.preprocess_standing().await;
        }

        if self.preproc_store.read().await.is_some() {
            return self.preprocess_persistent_execution().await;
        }

        {
            let mut node_clone = self.clone_avss_node().await;
            self.run_bounded_preprocessing(&mut node_clone).await?;
        }

        Ok(())
    }

    /// Keep each dealing within stoffelcrypto's wire limit. Version 0.1.2
    /// appends a sacrifice candidate for every requested triple, so requesting
    /// MAX_DEAL_BATCH triples at once would send twice that many commitments.
    async fn run_bounded_preprocessing(
        &self,
        node: &mut AvssMpcNode<F, Avid<AvssSessionId>, G>,
    ) -> Result<(), String> {
        let requested_triples = node.params.n_triples;
        let mut generated_target = node.preprocessing_material.lock().await.len().0;
        let mut rng = ark_std::rand::rngs::StdRng::from_entropy();
        loop {
            generated_target = generated_target
                .saturating_add(MAX_DEAL_BATCH / 2)
                .min(requested_triples);
            node.params.n_triples = generated_target;
            let result = PreprocessingMPCProtocol::<
                F,
                FeldmanShamirShare<F, G>,
                AvssExecutionNetwork,
            >::run_preprocessing(node, self.protocol_net.clone(), &mut rng)
            .await;
            node.params.n_triples = requested_triples;
            result.map_err(|error| format!("AVSS preprocessing failed: {error:?}"))?;
            if generated_target == requested_triples {
                return Ok(());
            }
        }
    }

    /// The store and key scope this engine's preprocessing material lives
    /// under, or `None` when no store is attached.
    ///
    /// The single place a store handle and a [`PreprocKeyScope`] are paired,
    /// so the refusal below — a standing *execution* owns its material in
    /// memory and must never persist it — guards the commit path as well as
    /// the draw, which building the scope inline used to bypass.
    async fn preproc_home(
        &self,
    ) -> Result<
        Option<(
            std::sync::Arc<dyn crate::storage::preproc::PreprocStore>,
            [u8; 32],
            PreprocKeyScope,
        )>,
        String,
    > {
        let store = self.preproc_store.read().await.clone();
        let config = *self.preproc_config.read().await;
        let (Some(store), Some((hash, field_kind))) = (store, config) else {
            return Ok(None);
        };
        if self.is_standing()
            && !self
                .use_program_preproc_reservoir
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(
                "standing execution preprocessing is owned in memory, not persisted".to_owned(),
            );
        }
        let scope = PreprocKeyScope::new(
            hash,
            field_kind,
            self.topology.n_parties(),
            self.topology.threshold(),
            self.local_identity,
        );
        Ok(Some((store, hash, scope)))
    }

    /// [`Self::preproc_home`] for the callers that cannot proceed without a
    /// store: the standing reservoir lifecycle.
    async fn preproc_scope(
        &self,
    ) -> Result<
        (
            std::sync::Arc<dyn crate::storage::preproc::PreprocStore>,
            [u8; 32],
            PreprocKeyScope,
        ),
        String,
    > {
        self.preproc_home().await?.ok_or_else(|| {
            "standing AVSS preprocessing requires configured preproc store and program hash"
                .to_owned()
        })
    }

    /// Exact preprocessing counts configured for this engine.
    ///
    /// The standing lifecycle includes these targets in the authenticated
    /// party proposal, so mismatched configurations are rejected before an
    /// interactive preprocessing protocol starts.
    pub async fn preproc_targets(&self) -> Result<PoolAvailability, String> {
        let node = self.clone_avss_node().await;
        Ok(PoolAvailability {
            beaver: preproc::u32_index(node.params.n_triples as u64, "AVSS beaver target")?,
            random: preproc::u32_index(node.params.n_v_random_shares as u64, "AVSS random target")?,
            prand_bit: 0,
            prand_int: 0,
        })
    }

    /// Install a destructively allocated reservoir bundle into this
    /// execution's private in-memory preprocessing pool.
    pub async fn activate_preallocated_standing(
        &self,
        bundle: OwnedPreprocBundle,
    ) -> Result<(), String> {
        if !self.is_standing() {
            return Err("preallocated AVSS activation requires standing mode".to_owned());
        }
        if self
            .use_program_preproc_reservoir
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err("an AVSS program reservoir cannot be activated as an execution".to_owned());
        }
        let targets = self.preproc_targets().await?;
        let availability = bundle.availability();
        if availability != targets {
            return Err(format!(
                "preallocated AVSS bundle does not match target: available={availability:?}, target={targets:?}"
            ));
        }
        self.activate_preproc_bundle(bundle).await?;
        // A preallocated bundle equals the targets, checked just above, so
        // activating it is this execution's whole preprocessing. A partial
        // bundle from the store is not, so loading one must not mark the
        // engine ready before `preprocess` has provisioned the targets.
        self.ready.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    async fn activate_preproc_bundle(&self, bundle: OwnedPreprocBundle) -> Result<(), String> {
        let triples = bundle
            .beaver
            .map(|item| {
                let mut decoded =
                    preproc::deserialize_avss_triples::<F, G>(&item.data, item.item_size, 0)?;
                ensure_decoded_count("preallocated AVSS triples", decoded.len(), item.count)?;
                Self::normalize_multiply_triples(&mut decoded);
                Ok::<_, String>(decoded)
            })
            .transpose()?;
        let random = bundle
            .random
            .map(|item| {
                let decoded =
                    preproc::deserialize_feldman_shares::<F, G>(&item.data, item.item_size, 0)?;
                ensure_decoded_count("preallocated AVSS random shares", decoded.len(), item.count)?;
                Ok::<_, String>(decoded)
            })
            .transpose()?;
        if bundle.prand_bit.is_some() || bundle.prand_int.is_some() {
            return Err("AVSS bundle contains HoneyBadger-only material".to_owned());
        }
        self.clone_avss_node()
            .await
            .preprocessing_material
            .lock()
            .await
            .add(triples, random);
        Ok(())
    }

    pub async fn standing_preproc_snapshot(&self) -> Result<StandingPreprocSnapshot, String> {
        let (store, _hash, scope) = self.preproc_scope().await?;
        standing_preproc_snapshot(store.as_ref(), scope)
            .await
            .map_err(String::from)
    }

    pub async fn install_standing_preproc_plan(
        &self,
        snapshots: Vec<StandingPreprocSnapshot>,
        fresh_generation_id: [u8; 32],
    ) -> Result<StandingPreprocPlan, String> {
        let (store, _hash, scope) = self.preproc_scope().await?;
        let targets = self.preproc_targets().await?;
        let plan = agree_standing_preproc_plan_for_party(
            store.as_ref(),
            scope,
            targets,
            &snapshots,
            self.topology.party_id(),
            self.topology.n_parties(),
            fresh_generation_id,
        )
        .await?;
        *self.standing_preproc_plan.lock().await = Some(plan);
        Ok(plan)
    }

    async fn preprocess_standing(&self) -> Result<(), String> {
        let targets = self.preproc_targets().await?;
        let plan = if self.topology.n_parties() == 1 {
            agree_standing_preproc_plan(
                targets,
                &[self.standing_preproc_snapshot().await?],
                crate::net::session::ExecutionId::new().into_bytes(),
            )?
        } else {
            self.standing_preproc_plan.lock().await.take().ok_or_else(|| {
                "multi-party standing AVSS preprocessing requires a party-agreed inventory plan before protocol startup"
                    .to_owned()
            })?
        };
        let (store, _hash, scope) = self.preproc_scope().await?;
        apply_standing_preproc_plan(store.as_ref(), scope, targets, plan, |needed| {
            self.top_up_exact(needed)
        })
        .await?;
        Ok(())
    }

    async fn top_up_exact(&self, needed: PoolAvailability) -> Result<(), String> {
        if needed == PoolAvailability::default() {
            return Ok(());
        }
        let (store, _hash, scope) = self.preproc_scope().await?;

        let mut node_clone = self.lease_node_with_emptied_pool_for_top_up().await;
        node_clone.params.n_triples = needed.beaver as usize;
        node_clone.params.n_v_random_shares = needed.random as usize;
        self.run_bounded_preprocessing(&mut node_clone).await?;

        // Commit exactly the agreed chunk. Draining whatever the round
        // happened to leave would bank the protocol's over-production, and the
        // standing agreement is exact: unequal per-party reservoir snapshots
        // force a Rebuild on the next execution.
        self.commit_generated_chunk(store.as_ref(), &scope, needed)
            .await?;

        Ok(())
    }

    /// Lease this node for a standing top-up, emptying its live pool first.
    ///
    /// [`Self::commit_generated_chunk`] commits everything it drains,
    /// so a top-up that began with material already in the pool would bank that
    /// material — and material already in the pool is material this engine may
    /// have served. Until now nothing inside the top-up prevented that; facts
    /// outside it did. Emptying the pool here makes the guarantee local:
    /// whatever this engine held before the round is destroyed rather than
    /// persisted, so what the top-up banks is material the round it is about to
    /// run produced.
    ///
    /// Destroying preprocessing material is a liveness cost, never a privacy
    /// one, which is why this is the safe direction to fail in.
    async fn lease_node_with_emptied_pool_for_top_up(&self) -> AvssNodeLease<F, G> {
        let node = self.clone_avss_node().await;
        *node.preprocessing_material.lock().await = AvssMPCNodePreprocMaterial::empty();
        node
    }

    /// Commit exactly the party-agreed chunk of a finished generation round to
    /// the store and leave the live pool empty.
    ///
    /// The store must never hold material this engine keeps: everything it
    /// holds is later handed to an execution, and an item two executions use is
    /// a privacy break. Protocol batch sizes can overproduce, and the agreement
    /// is exact (unequal per-party snapshots force a Rebuild), so the extras
    /// reach neither the reservoir nor the next chunk.
    ///
    /// Returns what was committed. Needs no network, so a test can seed the
    /// pool and check it directly.
    async fn commit_generated_chunk(
        &self,
        store: &dyn preproc::PreprocStore,
        scope: &PreprocKeyScope,
        chunk: PoolAvailability,
    ) -> Result<PoolAvailability, String> {
        let mut to_append: Vec<(PreprocKey, u32, u32, Vec<u8>)> = Vec::new();
        let mut committed = PoolAvailability::default();
        {
            let node = self.clone_avss_node().await;
            let mut prep = node.preprocessing_material.lock().await;
            if chunk.beaver > 0 {
                let items = prep
                    .take_triples(chunk.beaver as usize)
                    .map_err(|e| format!("{e:?}"))?;
                let (data, item_size) = preproc::serialize_avss_triples::<F, G>(&items)?;
                committed.beaver = preproc::u32_index(items.len() as u64, "committed AVSS beaver")?;
                to_append.push((scope.beaver_triple(), item_size, committed.beaver, data));
            }
            if chunk.random > 0 {
                let items = prep
                    .take_v_random_shares(chunk.random as usize)
                    .map_err(|e| format!("{e:?}"))?;
                let (data, item_size) = preproc::serialize_feldman_shares::<F, G>(&items)?;
                committed.random = preproc::u32_index(items.len() as u64, "committed AVSS random")?;
                to_append.push((scope.random_share(), item_size, committed.random, data));
            }
            *prep = AvssMPCNodePreprocMaterial::empty();
        }

        for (key, item_size, added, data) in to_append {
            store.append_items(&key, item_size, added, &data).await?;
        }

        Ok(committed)
    }

    /// Agree and refill the persistent inventory, then remove this execution's
    /// entire allocation before making any correlated material available in RAM.
    /// A subsequent process must refill consumed material rather than reuse it.
    async fn preprocess_persistent_execution(&self) -> Result<(), String> {
        let targets = self.preproc_targets().await?;
        let (store, hash, scope) = self.preproc_scope().await?;
        let held = store.scope_availability(&scope).await?;
        self.preprocess_standing().await?;
        if !held.covers(targets) {
            self.log_preproc_store(&format!(
                "The store {} (held={held:?}, target={targets:?}); committed the refilled {}",
                preproc::PREPROC_PARTIAL_LOAD_LOG_MARKER,
                preproc::PREPROC_COMMIT_LOG_MARKER,
            ));
        }
        let bundle = store.take_bundle_from_reservoir(&scope, targets).await?;
        let loaded = bundle.availability();
        self.activate_preproc_bundle(bundle).await?;
        self.log_preproc_store(&format!(
            "Loaded AVSS {} for program {} ({loaded:?})",
            preproc::PREPROC_LOAD_LOG_MARKER,
            hex::encode(hash),
        ));
        Ok(())
    }

    /// Printed as well as traced: the docker suites assert on these lines, and
    /// must not be silenced by an operator's `RUST_LOG`.
    fn log_preproc_store(&self, message: &str) {
        eprintln!("[party {}] {message}", self.topology.party_id());
        tracing::info!("{message}");
    }

    pub(super) async fn reserve_random_shares(
        &self,
        num_shares: usize,
    ) -> Result<Vec<FeldmanShamirShare<F, G>>, String> {
        let node = self.clone_avss_node().await;
        let result = node
            .preprocessing_material
            .lock()
            .await
            .take_v_random_shares(num_shares)
            .map_err(|error| format!("not enough AVSS random shares: {error:?}"));
        result
    }

    /// Reserve the correlated masks distributed to one external input client.
    /// Standing executions remove these shares from LMDB atomically before
    /// handing them to the input server; one-shot executions consume the
    /// engine's in-memory preprocessing material.
    pub async fn reserve_client_input_masks(
        &self,
        num_shares: usize,
    ) -> Result<Vec<FeldmanShamirShare<F, G>>, String> {
        self.reserve_random_shares(num_shares).await
    }
}

/// Item-level evidence that V-0's open question has the same answer on the
/// AVSS engine as on HoneyBadger, and that the answer is adverse.
///
/// The HoneyBadger counterpart is
/// `net::mpc::honeybadger::preprocessing::persisted_item_identity_tests`. This
/// module exists because the two engines persist independently: AVSS has its
/// own `persist_preproc`/`try_load_preproc`, so "HB leaks" does not by itself
/// establish anything about AVSS. It is driven through the real engine, the
/// real store and the real `reserve_client_input_masks`.
///
/// Approximation, stated plainly: `run_preprocessing` needs a live network, so
/// the engine's pool is seeded with distinguishable shares instead of
/// generated. Everything downstream of that — persistence, the store, the load
/// and the draw — is production code in production order.
#[cfg(test)]
mod persisted_item_identity_tests {
    use super::*;
    use crate::net::mpc::avss::{AvssEngineConfig, AvssMpcEngine};
    use crate::net::mpc::session_config::MpcSessionConfig;
    use crate::net::mpc_engine::MpcEngine;
    use crate::storage::preproc::{LmdbPreprocStore, PreprocStore};
    use ark_bls12_381::{Fr, G1Projective as G1};
    use ark_ec::PrimeGroup;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    use std::sync::Arc;
    use stoffelnet::transports::quic::QuicNetworkManager;

    const N: usize = 4;
    const T: usize = 1;
    const PARTY: usize = 0;

    fn next_instance_id() -> u64 {
        static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(7_200_000);
        NEXT_INSTANCE_ID.fetch_add(1, AtomicOrdering::Relaxed)
    }

    /// One engine is one execution. The instance id differs every time; the
    /// node identity and `(n, t)` that key the preprocessing store do not,
    /// because that is the configuration V-0 is about.
    ///
    /// `random_target` is what the engine declares it needs. A one-shot commit
    /// keeps exactly that back for this execution and writes only the surplus
    /// above it, so the target has to be the number of masks the execution
    /// actually draws. The default (`DEFAULT_N_RANDOM_SHARES` = 16) exceeds
    /// anything a unit test seeds, which would leave no surplus and nothing in
    /// the store.
    async fn one_shot_engine(random_target: usize) -> Arc<AvssMpcEngine<Fr, G1>> {
        let session = MpcSessionConfig::try_new(
            next_instance_id(),
            PARTY,
            N,
            T,
            Arc::new(QuicNetworkManager::new()),
        )
        .expect("valid topology");
        AvssMpcEngine::<Fr, G1>::from_config(
            AvssEngineConfig::new(session, Fr::from(9u64), Arc::new(vec![G1::generator(); N]))
                .with_preprocessing_counts(random_target, 0),
        )
        .await
        .expect("engine construction should succeed")
    }

    /// A mask share whose secret names its index, so an item is identified by
    /// CONTENT rather than by the cursor position it came from.
    fn labelled_mask(index: u64) -> FeldmanShamirShare<Fr, G1> {
        FeldmanShamirShare::new(
            Fr::from(2_000 + index),
            PARTY + 1,
            T,
            vec![G1::generator(); T + 1],
        )
        .expect("valid Feldman share")
    }

    /// Content identity by the exact bytes the store holds for this item.
    fn mask_content(share: &FeldmanShamirShare<Fr, G1>) -> Vec<u8> {
        preproc::serialize_feldman_shares::<Fr, G1>(std::slice::from_ref(share))
            .expect("serialize one mask")
            .0
    }

    /// A standing AVSS execution cannot persist, and cannot be made to by the
    /// commit path.
    ///
    /// This is the refusal in [`Self::preproc_home`]: a standing engine that
    /// has not opted into the program reservoir
    /// (`use_program_preproc_reservoir`) owns its material in memory, so
    /// pairing a store handle with a [`PreprocKeyScope`] for it is an error.
    ///
    /// It is pinned because the fix made it load-bearing on a second path.
    /// `persist_preproc` used to build its own `PreprocKeyScope` inline and so
    /// never consulted this refusal at all; it now goes through
    /// `preproc_home`, which is what makes "a standing execution's material is
    /// never committed" structural rather than a side effect of
    /// `preprocess()`'s early return. One edit to that early return used to
    /// turn this into a live defect. Deleting the refusal from both engines
    /// leaves every other test in the crate green.
    ///
    /// Both directions are asserted: refused while the engine owns its
    /// material in memory, permitted once it opts in, because the standing
    /// reservoir lifecycle depends on exactly that pairing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_standing_execution_is_refused_the_store_until_it_opts_into_the_reservoir() {
        let dir = tempfile::tempdir().expect("temp store dir");
        let store = Arc::new(LmdbPreprocStore::open(dir.path()).expect("open store"));

        let session = MpcSessionConfig::try_new(
            next_instance_id(),
            PARTY,
            N,
            T,
            Arc::new(QuicNetworkManager::new()),
        )
        .expect("valid topology");
        let engine = AvssMpcEngine::<Fr, G1>::from_config(
            AvssEngineConfig::new(session, Fr::from(9u64), Arc::new(vec![G1::generator(); N]))
                .with_preprocessing_counts(4, 0)
                .with_deployment_mode(crate::net::engine_config::DeploymentMode::Standing),
        )
        .await
        .expect("engine construction should succeed");
        assert!(engine.is_standing());
        engine
            .preproc_persistence_ops()
            .expect("AVSS supports preprocessing persistence")
            .set_preproc_store(store.clone(), [0x3e; 32])
            .expect("attach the store");

        // Seed the pool, so a commit that was wrongly allowed would have
        // material to write and the emptiness check below could not pass by
        // accident.
        let generated: Vec<_> = (0..4).map(labelled_mask).collect();
        engine
            .clone_avss_node()
            .await
            .preprocessing_material
            .lock()
            .await
            .add(None, Some(generated));

        let error = engine
            .preproc_home()
            .await
            .map(|_| ())
            .expect_err("a standing engine that owns its material in memory must be refused");
        assert!(error.contains("owned in memory, not persisted"), "{error}");

        // Opting in is what the standing reservoir lifecycle does, and it is
        // the only thing that may pair a store with a scope here. Taking the
        // scope from production code rather than rebuilding it keeps this
        // test honest about which keys the refused commit would have written.
        engine.use_program_preproc_reservoir();
        let (_store, _hash, scope) = engine
            .preproc_home()
            .await
            .expect("the reservoir lifecycle may pair a store with a scope")
            .expect("the store is attached");
        assert_eq!(
            store
                .scope_availability(&scope)
                .await
                .expect("read the scope"),
            PoolAvailability::default(),
            "nothing a standing execution holds may reach the store"
        );
    }

    /// The standing half of the same division on AVSS.
    ///
    /// `top_up_exact` commits exactly the party-agreed chunk and clears the
    /// live pool. The clear is what keeps generated material from existing in
    /// two places at once, and the exact drain is what keeps the reservoir a
    /// deterministic function of the program: AVSS used to bank whatever the
    /// round happened to leave, so two parties whose batch sizes differed
    /// would hold different inventories and force a Rebuild.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_standing_commit_keeps_nothing_and_banks_no_overproduction() {
        const PRODUCED: u64 = 5;
        const AGREED: u32 = 3;

        let dir = tempfile::tempdir().expect("temp store dir");
        let store = Arc::new(LmdbPreprocStore::open(dir.path()).expect("open store"));
        let program_hash = [0x83; 32];
        let engine = one_shot_engine(AGREED as usize).await;
        engine
            .preproc_persistence_ops()
            .expect("AVSS supports preprocessing persistence")
            .set_preproc_store(store.clone(), program_hash)
            .expect("attach the store");

        engine
            .clone_avss_node()
            .await
            .preprocessing_material
            .lock()
            .await
            .add(None, Some((0..PRODUCED).map(labelled_mask).collect()));

        let (_store, _hash, scope) = engine
            .preproc_home()
            .await
            .expect("the store is attached")
            .expect("the store is attached");
        let agreed = PoolAvailability {
            beaver: 0,
            random: AGREED,
            prand_bit: 0,
            prand_int: 0,
        };
        let committed = engine
            .commit_generated_chunk(store.as_ref(), &scope, agreed)
            .await
            .expect("commit the agreed chunk");

        assert_eq!(
            committed, agreed,
            "a standing commit writes exactly what the parties agreed"
        );
        assert_eq!(
            store.scope_availability(&scope).await.unwrap(),
            agreed,
            "the reservoir holds the agreed chunk and not the {} masks of \
             over-production",
            PRODUCED - u64::from(AGREED)
        );
        assert_eq!(
            engine
                .clone_avss_node()
                .await
                .preprocessing_material
                .lock()
                .await
                .len(),
            (0, 0),
            "a standing commit must leave this engine holding nothing: every \
             mask it wrote belongs to a future execution's bundle, and the \
             over-production belongs to nobody"
        );
    }

    /// The AVSS twin of the standing top-up's pool clear.
    ///
    /// the commit commits everything it drains, so a top-up that began with
    /// material already in the pool — material a live engine may have served —
    /// would bank it for a later execution to draw. Nothing inside the top-up
    /// used to prevent that; facts outside it did.
    ///
    /// Two assertions, matching the HoneyBadger pair. The first drives the real
    /// `top_up_exact`, and the hazard is live rather than theoretical: deleting
    /// the clear makes the top-up return `Ok(())` immediately, because
    /// `run_preprocessing` finds the pool already holding what it was asked for
    /// and does nothing, and the commit then banks the inherited masks — the
    /// store assertion fails with `random: 2` present. With the clear, the
    /// round has an empty pool and no peers, so it never returns and the test
    /// abandons it at the timeout. The second composes the clear with a commit,
    /// standing in for the round, and asserts at mask-content level that the
    /// reservoir holds the round's own output and nothing the engine inherited.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_standing_top_up_destroys_the_pool_it_inherited_before_generating() {
        const INHERITED: u64 = 4;
        const AGREED: u32 = 2;

        let dir = tempfile::tempdir().expect("temp store dir");
        let store = Arc::new(LmdbPreprocStore::open(dir.path()).expect("open store"));
        let program_hash = [0x9e; 32];
        let engine = one_shot_engine(AGREED as usize).await;
        engine
            .preproc_persistence_ops()
            .expect("AVSS supports preprocessing persistence")
            .set_preproc_store(store.clone(), program_hash)
            .expect("attach the store");

        let inherited: Vec<_> = (0..INHERITED).map(labelled_mask).collect();
        engine
            .clone_avss_node()
            .await
            .preprocessing_material
            .lock()
            .await
            .add(None, Some(inherited.clone()));

        let needed = PoolAvailability {
            beaver: 0,
            random: AGREED,
            prand_bit: 0,
            prand_int: 0,
        };
        // Abandoned at the timeout once the pool is empty, because an
        // interactive round with no peers never returns. What the engine and
        // the store hold afterwards is the subject, not how this resolves.
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(750),
            engine.top_up_exact(needed),
        )
        .await;

        assert_eq!(
            engine
                .clone_avss_node()
                .await
                .preprocessing_material
                .lock()
                .await
                .len(),
            (0, 0),
            "a top-up must not carry an inherited pool into the round it is \
             about to commit from"
        );
        let (_store, _hash, scope) = engine
            .preproc_home()
            .await
            .expect("the store is attached")
            .expect("the store is attached");
        assert_eq!(
            store.scope_availability(&scope).await.unwrap(),
            PoolAvailability::default(),
            "no mask this engine was holding before the top-up may reach the \
             reservoir, where a later execution would draw it"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_standing_top_up_banks_the_round_it_ran_and_never_what_it_inherited() {
        const INHERITED: u64 = 4;
        const GENERATED: u64 = 4;
        const AGREED: u32 = 3;

        let dir = tempfile::tempdir().expect("temp store dir");
        let store = Arc::new(LmdbPreprocStore::open(dir.path()).expect("open store"));
        let program_hash = [0x9f; 32];
        let engine = one_shot_engine(AGREED as usize).await;
        engine
            .preproc_persistence_ops()
            .expect("AVSS supports preprocessing persistence")
            .set_preproc_store(store.clone(), program_hash)
            .expect("attach the store");

        let inherited: Vec<_> = (0..INHERITED).map(labelled_mask).collect();
        engine
            .clone_avss_node()
            .await
            .preprocessing_material
            .lock()
            .await
            .add(None, Some(inherited.clone()));

        // Step 1 of the real `top_up_exact`.
        drop(engine.lease_node_with_emptied_pool_for_top_up().await);

        // Step 2 stands in for `run_preprocessing`: labels disjoint from the
        // inherited ones, so the store's contents name their origin.
        let generated: Vec<_> = (100..100 + GENERATED).map(labelled_mask).collect();
        engine
            .clone_avss_node()
            .await
            .preprocessing_material
            .lock()
            .await
            .add(None, Some(generated.clone()));

        // Step 3, unchanged production code.
        let (_store, _hash, scope) = engine
            .preproc_home()
            .await
            .expect("the store is attached")
            .expect("the store is attached");
        let agreed = PoolAvailability {
            beaver: 0,
            random: AGREED,
            prand_bit: 0,
            prand_int: 0,
        };
        engine
            .commit_generated_chunk(store.as_ref(), &scope, agreed)
            .await
            .expect("commit the agreed chunk");

        let blob = store
            .load(&scope.random_share())
            .await
            .unwrap()
            .expect("masks were banked");
        let banked =
            preproc::deserialize_feldman_shares::<Fr, G1>(&blob.data, blob.meta.item_size, 0)
                .expect("decode the banked masks");
        let banked_content = banked.iter().map(mask_content).collect::<Vec<_>>();
        for (index, mask) in inherited.iter().map(mask_content).enumerate() {
            assert!(
                !banked_content.contains(&mask),
                "the reservoir holds inherited mask {index}, which this engine \
                 was already able to serve"
            );
        }
        assert_eq!(
            banked_content,
            generated[..AGREED as usize]
                .iter()
                .map(mask_content)
                .collect::<Vec<_>>(),
            "the reservoir must hold the front of the round's own output"
        );
    }
}
