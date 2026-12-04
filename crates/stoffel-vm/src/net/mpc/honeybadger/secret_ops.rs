//! Secret division and comparison on HoneyBadger shares.
//!
//! These route to mpc-protocols' `div_fixed`, `lt/gt/le/ge_{int,fixed}` and
//! `eq_int`. Their preprocessing (PreMulC bundles, RandBit/PRandInt masks,
//! `[r]/[r^-1]` pairs) is sized by mpc-protocols from declared operations, so
//! each call declares a pool of operations of its exact width before the
//! protocol tops up.

use super::{HoneyBadgerMpcEngine, RBCImpl};
use crate::net::curve::SupportedMpcField;
use crate::net::mpc_engine::{MpcEngine, SecretBinaryOp, SecretComparison};
use ark_ec::{CurveGroup, PrimeGroup};
use std::sync::Arc;
use stoffel_vm_types::core_types::{ShareData, ShareType};
use stoffelmpc_mpc::common::types::fixed::{FixedPointPrecision, SecretFixedPoint};
use stoffelmpc_mpc::common::types::integer::SecretInt;
use stoffelmpc_mpc::common::MPCTypeOps;
use stoffelmpc_mpc::honeybadger::robust_interpolate::robust_interpolate::RobustShare;
use stoffelmpc_mpc::honeybadger::HoneyBadgerMPCNode;
use stoffelnet::network_utils::Network;

/// Operations of one shape provisioned per one-shot preprocessing top-up, so
/// a program running many comparisons or divisions amortizes the offline
/// rounds instead of paying them on every call. Mirrors the pool sizes the
/// fixed-point multiply and constant-division paths use.
const SECRET_OP_POOL: usize = 16;

/// The integer width an operand of `ty` is compared at. An unsigned `b`-bit
/// value lies in `[0, 2^b)`, which is a signed `(b + 1)`-bit value.
fn signed_compare_bits(ty: ShareType) -> Option<usize> {
    match ty {
        ShareType::SecretInt { bit_length } => Some(bit_length),
        ShareType::SecretUInt { bit_length } => Some(bit_length + 1),
        _ => None,
    }
}

impl<F, G> HoneyBadgerMpcEngine<F, G>
where
    F: SupportedMpcField,
    G: CurveGroup<ScalarField = F> + PrimeGroup + Send + Sync + 'static,
{
    pub async fn secret_binary_op_async(
        &self,
        op: SecretBinaryOp,
        ty: ShareType,
        left: &[u8],
        right: &[u8],
    ) -> Result<ShareData, String> {
        let name = op.function_name();
        if !self.is_ready() {
            return Err("MPC engine not ready".into());
        }
        // Standing sessions draw from an agreed, pre-reserved reservoir that
        // has no PreMulC bundles or inverse pairs; generating them here would
        // run an unplanned interactive protocol mid-execution.
        if self.is_standing() {
            return Err(format!(
                "{name} is not supported in standing sessions yet; run it in one-shot mode"
            ));
        }

        let left = Self::decode_share(left)?;
        let right = Self::decode_share(right)?;
        let mut node = self.clone_node().await;
        let result =
            run_secret_binary_op(&mut node, self.protocol_net.clone(), op, ty, left, right).await?;
        Self::encode_share(&result).map(|bytes| ShareData::Opaque(bytes.into()))
    }
}

pub(crate) async fn run_secret_binary_op<F, N>(
    node: &mut HoneyBadgerMPCNode<F, RBCImpl>,
    net: Arc<N>,
    op: SecretBinaryOp,
    ty: ShareType,
    left_share: RobustShare<F>,
    right_share: RobustShare<F>,
) -> Result<RobustShare<F>, String>
where
    F: SupportedMpcField,
    N: Network + Send + Sync + 'static,
{
    let name = op.function_name();
    let operation = match op {
        SecretBinaryOp::Predicate(SecretComparison::Lt) => SecretBinaryOp::Lt,
        SecretBinaryOp::Predicate(SecretComparison::Gt) => SecretBinaryOp::Gt,
        SecretBinaryOp::Predicate(SecretComparison::Le) => SecretBinaryOp::Le,
        SecretBinaryOp::Predicate(SecretComparison::Ge) => SecretBinaryOp::Ge,
        SecretBinaryOp::Predicate(SecretComparison::Eq) => SecretBinaryOp::Eq,
        _ => op,
    };
    let result = match (operation, ty) {
        (SecretBinaryOp::Div, ShareType::SecretFixedPoint { precision }) => {
            let (k, f) = (precision.total_bits(), precision.fractional_bits());
            let p = FixedPointPrecision::new(k, f);
            node.params.add_fpdiv_ops(k, f, SECRET_OP_POOL);
            let x = SecretFixedPoint::new_with_precision(left_share, p);
            let y = SecretFixedPoint::new_with_precision(right_share, p);
            // The divisor-is-zero flag stays secret; the quotient is
            // meaningless when it is set, as documented on `Share.div`.
            let (quotient, _is_zero) = node
                .div_fixed(x, y, net)
                .await
                .map_err(|e| format!("{name} failed: {e:?}"))?;
            quotient.value().clone()
        }
        (SecretBinaryOp::Div, _) => {
            return Err(format!(
                "{name} requires secret fixed-point shares, got {ty:?}; \
                     integer division of secret shares is not supported"
            ));
        }
        (_, ShareType::SecretFixedPoint { precision }) => {
            let (k, f) = (precision.total_bits(), precision.fractional_bits());
            let p = FixedPointPrecision::new(k, f);
            let x = SecretFixedPoint::new_with_precision(left_share, p);
            let y = SecretFixedPoint::new_with_precision(right_share, p);
            // Comparisons test the sign of a difference in (-2^k, 2^k),
            // which LTZ runs one bit wider.
            if operation == SecretBinaryOp::Eq && op.is_predicate() {
                // A tolerance of one raw unit compares the encoded values exactly.
                node.params.add_ltz_ops(k + 2, SECRET_OP_POOL * 2);
            } else {
                node.params.add_ltz_ops(k + 1, SECRET_OP_POOL);
            }
            let out = match operation {
                SecretBinaryOp::Lt => node.lt_fixed(x, y, net).await,
                SecretBinaryOp::Gt => node.gt_fixed(x, y, net).await,
                SecretBinaryOp::Le => node.le_fixed(x, y, net).await,
                SecretBinaryOp::Ge => node.ge_fixed(x, y, net).await,
                SecretBinaryOp::Eq if op.is_predicate() => node.eq_fixed(x, y, 0, net).await,
                SecretBinaryOp::Eq => {
                    return Err(format!(
                        "{name} is not supported for fixed-point shares; \
                             compare with a tolerance using Share.lt/Share.gt"
                    ));
                }
                SecretBinaryOp::Div | SecretBinaryOp::Predicate(_) => unreachable!("handled above"),
            }
            .map_err(|e| format!("{name} failed: {e:?}"))?;
            let mut bit = out.value().clone();
            if op.is_predicate() {
                // Fixed-point comparison returns 0 or 2^f in the field.
                let inverse_scale = F::from(2u64)
                    .pow([f as u64])
                    .inverse()
                    .expect("a power of two is nonzero in the MPC field");
                bit = (bit * inverse_scale).map_err(|e| format!("{name} failed: {e:?}"))?;
            }
            bit
        }
        (_, _) => {
            let k = signed_compare_bits(ty).ok_or_else(|| {
                format!("{name} requires integer or fixed-point shares, got {ty:?}")
            })?;
            let x = SecretInt::new(left_share, k);
            let y = SecretInt::new(right_share, k);
            let out = match operation {
                SecretBinaryOp::Eq => {
                    node.params.add_eqz_ops(k, SECRET_OP_POOL);
                    node.eq_int(x, y, net).await
                }
                SecretBinaryOp::Lt
                | SecretBinaryOp::Gt
                | SecretBinaryOp::Le
                | SecretBinaryOp::Ge => {
                    node.params.add_ltz_ops(k + 1, SECRET_OP_POOL);
                    match operation {
                        SecretBinaryOp::Lt => node.lt_int(x, y, net).await,
                        SecretBinaryOp::Gt => node.gt_int(x, y, net).await,
                        SecretBinaryOp::Le => node.le_int(x, y, net).await,
                        _ => node.ge_int(x, y, net).await,
                    }
                }
                SecretBinaryOp::Div | SecretBinaryOp::Predicate(_) => unreachable!("handled above"),
            }
            .map_err(|e| format!("{name} failed: {e:?}"))?;
            out.share().clone()
        }
    };

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::signed_compare_bits;
    use stoffel_vm_types::core_types::ShareType;

    #[test]
    fn unsigned_operands_compare_one_bit_wider() {
        assert_eq!(signed_compare_bits(ShareType::secret_int(64)), Some(64));
        assert_eq!(signed_compare_bits(ShareType::secret_uint(8)), Some(9));
        assert_eq!(signed_compare_bits(ShareType::SecretField), None);
        assert_eq!(
            signed_compare_bits(ShareType::default_secret_fixed_point()),
            None
        );
    }
}
