use super::HoneyBadgerMpcEngine;
use crate::net::curve::{MpcCurveConfig, SupportedMpcField};
use crate::net::mpc_engine::{
    DurableIdentityDigest, MpcCapabilities, MpcEngine, MpcEngineClientOps, MpcEngineClientOutput,
    MpcEngineConsensus, MpcEngineMultiplication, MpcEngineOpenInExponent,
    MpcEngineOperationResultExt, MpcEnginePreprocPersistence, MpcEngineRandomness,
    MpcEngineReservation, MpcSessionTopology,
};
use ark_ec::{CurveGroup, PrimeGroup};
use std::any::TypeId;
use std::sync::atomic::Ordering;
use stoffel_vm_types::core_types::{
    ClearShareInput, ClearShareValue, ShareData, ShareType, BOOLEAN_SECRET_INT_BITS,
};
use stoffelmpc_mpc::common::SecretSharingScheme;
use stoffelmpc_mpc::honeybadger::robust_interpolate::robust_interpolate::RobustShare;

impl<F, G> MpcEngine for HoneyBadgerMpcEngine<F, G>
where
    F: SupportedMpcField,
    G: CurveGroup<ScalarField = F> + PrimeGroup + Send + Sync + 'static,
{
    fn protocol_name(&self) -> &'static str {
        "honeybadger-mpc"
    }

    fn topology(&self) -> MpcSessionTopology {
        HoneyBadgerMpcEngine::topology(self)
    }

    fn local_identity(&self) -> DurableIdentityDigest {
        self.local_identity
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    fn start(&self) -> crate::net::mpc_engine::MpcEngineResult<()> {
        // Mark engine as ready in test/single-process scenarios. Real deployments should call `preprocess()`.
        self.ready.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn input_share(
        &self,
        clear: ClearShareInput,
    ) -> crate::net::mpc_engine::MpcEngineResult<ShareData> {
        (|| -> Result<ShareData, String> {
            match clear.into_parts() {
                (ShareType::SecretInt { .. }, ClearShareValue::Integer(v)) => {
                    let secret = crate::net::curve::field_from_i64::<F>(v);
                    let share = RobustShare::new(
                        secret,
                        self.topology.party_id(),
                        self.topology.threshold(),
                    );
                    Self::encode_share(&share).map(|v| ShareData::Opaque(v.into()))
                }
                (ShareType::SecretUInt { .. }, ClearShareValue::UnsignedInteger(v)) => {
                    let secret = crate::net::curve::field_from_u64::<F>(v);
                    let share = RobustShare::new(
                        secret,
                        self.topology.party_id(),
                        self.topology.threshold(),
                    );
                    Self::encode_share(&share).map(|v| ShareData::Opaque(v.into()))
                }
                (
                    ShareType::SecretInt {
                        bit_length: BOOLEAN_SECRET_INT_BITS,
                    },
                    ClearShareValue::Boolean(b),
                ) => {
                    let secret = if b { F::from(1u64) } else { F::from(0u64) };
                    let share = RobustShare::new(
                        secret,
                        self.topology.party_id(),
                        self.topology.threshold(),
                    );
                    Self::encode_share(&share).map(|v| ShareData::Opaque(v.into()))
                }
                (ShareType::SecretFixedPoint { precision }, ClearShareValue::FixedPoint(fp)) => {
                    let scaled_value = crate::net::curve::fixed_point_float_to_i64(precision, fp)?;
                    let secret = crate::net::curve::field_from_i64(scaled_value);
                    let share = RobustShare::new(
                        secret,
                        self.topology.party_id(),
                        self.topology.threshold(),
                    );
                    Self::encode_share(&share).map(|v| ShareData::Opaque(v.into()))
                }
                _ => Err("Unsupported type for input_share".to_string()),
            }
        })()
        .map_mpc_engine_operation("input_share")
    }

    fn open_share(
        &self,
        ty: ShareType,
        share_bytes: &[u8],
    ) -> crate::net::mpc_engine::MpcEngineResult<ClearShareValue> {
        (|| -> Result<ClearShareValue, String> {
            let type_key = match ty {
                ShareType::SecretField => {
                    return Err("SecretField requires Share.open_field".to_owned())
                }
                ShareType::SecretInt { bit_length } => format!("hb-int-{bit_length}"),
                ShareType::SecretUInt { bit_length } => format!("hb-uint-{bit_length}"),
                ShareType::SecretFixedPoint { precision } => {
                    format!("hb-fixed-{}-{}", precision.k(), precision.f())
                }
            };

            let seq = self.open_registry().insert_single_next(
                &type_key,
                self.topology.party_id(),
                share_bytes.to_vec(),
            )?;
            let wire_message = crate::net::open_registry::encode_single_share_wire_message(
                self.current_instance_id(),
                seq,
                &type_key,
                self.topology.party_id(),
                share_bytes,
            )?;
            self.broadcast_open_registry_payload_sync(wire_message)?;

            let required = Self::robust_open_required_contributions(self.topology.threshold());
            let n = self.topology.n_parties();
            let t = self.topology.threshold();

            self.open_registry().open_share_at_wait(
                self.topology.party_id(),
                &type_key,
                seq,
                share_bytes,
                required,
                |collected| {
                    let mut shares: Vec<RobustShare<F>> = Vec::with_capacity(collected.len());
                    for bytes in collected {
                        shares.push(Self::decode_share(bytes)?);
                    }

                    tracing::debug!(
                        "open_share reconstruction: n={}, required={}, shares.len()={}",
                        n,
                        required,
                        shares.len()
                    );

                    let (_deg, secret) = RobustShare::recover_secret(&shares, n, t)
                        .map_err(|e| format!("recover_secret: {:?}", e))?;
                    Self::field_to_clear_share_value(ty, secret)
                },
            )
        })()
        .map_mpc_engine_operation("open_share")
    }

    fn batch_open_shares(
        &self,
        ty: ShareType,
        shares: &[Vec<u8>],
    ) -> crate::net::mpc_engine::MpcEngineResult<Vec<ClearShareValue>> {
        (|| -> Result<Vec<ClearShareValue>, String> {
            let type_key = match ty {
                ShareType::SecretField => {
                    return Err("SecretField requires Share.open_field".to_owned())
                }
                ShareType::SecretInt { bit_length } => format!("hb-batch-int-{bit_length}"),
                ShareType::SecretUInt { bit_length } => format!("hb-batch-uint-{bit_length}"),
                ShareType::SecretFixedPoint { precision } => {
                    format!("hb-batch-fixed-{}-{}", precision.k(), precision.f())
                }
            };

            let seq = self.open_registry().insert_batch_next(
                &type_key,
                self.topology.party_id(),
                shares.to_vec(),
            )?;
            let wire_message = crate::net::open_registry::encode_batch_share_wire_message(
                self.current_instance_id(),
                seq,
                &type_key,
                self.topology.party_id(),
                shares,
            )?;
            self.broadcast_open_registry_payload_sync(wire_message)?;

            let required = Self::robust_open_required_contributions(self.topology.threshold());
            let n = self.topology.n_parties();
            let t = self.topology.threshold();

            self.open_registry().batch_open_at_wait(
                self.topology.party_id(),
                &type_key,
                seq,
                shares,
                required,
                |collected, pos| {
                    let mut decoded_shares: Vec<RobustShare<F>> =
                        Vec::with_capacity(collected.len());
                    for bytes in collected {
                        decoded_shares.push(Self::decode_share(bytes)?);
                    }

                    let (_deg, secret) = RobustShare::recover_secret(&decoded_shares, n, t)
                        .map_err(|e| format!("batch recover_secret pos {}: {:?}", pos, e))?;
                    Self::field_to_clear_share_value(ty, secret)
                },
            )
        })()
        .map_mpc_engine_operation("batch_open_shares")
    }

    fn shutdown(&self) {
        self.ready.store(false, Ordering::SeqCst);
    }

    fn curve_config(&self) -> MpcCurveConfig {
        if TypeId::of::<G>() == TypeId::of::<ark_bls12_381::G1Projective>() {
            MpcCurveConfig::Bls12_381
        } else if TypeId::of::<G>() == TypeId::of::<ark_bn254::G1Projective>() {
            MpcCurveConfig::Bn254
        } else if TypeId::of::<G>() == TypeId::of::<ark_curve25519::EdwardsProjective>() {
            MpcCurveConfig::Curve25519
        } else if TypeId::of::<G>() == TypeId::of::<ark_ed25519::EdwardsProjective>() {
            MpcCurveConfig::Ed25519
        } else if TypeId::of::<G>() == TypeId::of::<ark_secp256k1::Projective>() {
            MpcCurveConfig::Secp256k1
        } else if TypeId::of::<G>() == TypeId::of::<ark_secp256r1::Projective>() {
            MpcCurveConfig::Secp256r1
        } else {
            F::CURVE_CONFIG
        }
    }

    /// Runtime capabilities of *this* engine, as opposed to the backend
    /// family's static metadata in [`crate::net::backend::MpcBackendKind::capabilities`].
    ///
    /// `RESERVATION` is offered only by a standing engine. A one-shot engine
    /// generates its pool for one execution and takes its masks out of that
    /// live pool directly, so it has no mask to serve through
    /// [`MpcEngineReservation`] — see that trait's documentation for why
    /// serving one out of the store instead is the defect being avoided. The
    /// deployment mode is fixed when the engine is built, so this is a constant
    /// per instance.
    fn capabilities(&self) -> MpcCapabilities {
        let mut capabilities = MpcCapabilities::MULTIPLICATION
            | MpcCapabilities::CLIENT_INPUT
            | MpcCapabilities::CLIENT_OUTPUT
            | MpcCapabilities::CONSENSUS
            | MpcCapabilities::RANDOMNESS
            | MpcCapabilities::FIELD_OPEN
            | MpcCapabilities::PREPROC_PERSISTENCE;
        // RobustShare has no authenticated polynomial commitments. The
        // operation is supported only by the threshold-zero compatibility path.
        if self.topology.threshold() == 0 {
            capabilities |= MpcCapabilities::OPEN_IN_EXP;
        }
        if self.is_standing() {
            capabilities |= MpcCapabilities::RESERVATION;
        }
        capabilities
    }

    fn as_consensus(&self) -> Option<&dyn MpcEngineConsensus> {
        Some(self)
    }

    fn as_multiplication(&self) -> Option<&dyn MpcEngineMultiplication> {
        Some(self)
    }

    fn as_client_ops(&self) -> Option<&dyn MpcEngineClientOps> {
        Some(self)
    }

    fn as_client_output(&self) -> Option<&dyn MpcEngineClientOutput> {
        Some(self)
    }

    fn as_open_in_exp(&self) -> Option<&dyn MpcEngineOpenInExponent> {
        (self.topology.threshold() == 0).then_some(self)
    }

    fn as_randomness(&self) -> Option<&dyn MpcEngineRandomness> {
        Some(self)
    }

    fn as_field_open(&self) -> Option<&dyn crate::net::mpc_engine::MpcEngineFieldOpen> {
        Some(self)
    }

    /// Standing engines only, matching [`Self::capabilities`]: both must agree,
    /// or `reservation_ops` reports an engine that advertises reservation
    /// without implementing it.
    fn as_reservation(&self) -> Option<&dyn MpcEngineReservation> {
        self.is_standing()
            .then_some(self as &dyn MpcEngineReservation)
    }

    fn as_preproc_persistence(&self) -> Option<&dyn MpcEnginePreprocPersistence> {
        Some(self)
    }
}
