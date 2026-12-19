//! MPC integration helpers for the Stoffel VM.
//! Minimal public API kept to avoid cross-crate trait bound conflicts.
//! Use the MpcEngine abstraction (net::mpc_engine) to attach an engine to VMState for VM usage.

use super::backend::MpcBackendKind;
use super::protocol_ids::derive_protocol_instance_id_u32;
use serde::{Deserialize, Serialize};
use stoffel_vm_types::compiled_binary::{SecretOpCount, SecretOpKind};
use stoffel_vm_types::core_types::DEFAULT_FIXED_POINT_FRACTIONAL_BITS;
use stoffel_vm_types::core_types::DEFAULT_FIXED_POINT_TOTAL_BITS;
use stoffelmpc_mpc::common::types::fixed::FixedPointPrecision;
use stoffelmpc_mpc::honeybadger::preprocessing::PreprocDemand;
use stoffelmpc_mpc::honeybadger::{HoneyBadgerMPCNodeOpts, MIN_STATISTICAL_SECURITY};
const DEFAULT_MIN_PARTIES: usize = 5;
const DEFAULT_THRESHOLD: usize = 1;
const DEFAULT_PROTOCOL_TIMEOUT_SECONDS: u64 = 600;
#[allow(dead_code)]
fn derive_randbit_count(n_random_shares: usize) -> usize {
    std::cmp::max(n_random_shares, DEFAULT_FIXED_POINT_FRACTIONAL_BITS)
}
#[allow(dead_code)]
fn derive_prandint_count(n_triples: usize, n_random_shares: usize) -> usize {
    std::cmp::max(n_triples.max(1), n_random_shares.max(1))
}
pub fn honeybadger_protocol_instance_id(instance_id: u64) -> u32 {
    derive_protocol_instance_id_u32(b"honeybadger", instance_id)
}

pub fn honeybadger_protocol_timeout() -> std::time::Duration {
    let seconds = std::env::var("STOFFEL_MPC_PROTOCOL_TIMEOUT_SECONDS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_PROTOCOL_TIMEOUT_SECONDS);
    std::time::Duration::from_secs(seconds)
}

/// Derive the AVSS protocol instance id from the VM session id.
pub fn avss_protocol_instance_id(instance_id: u64) -> u32 {
    derive_protocol_instance_id_u32(b"avss", instance_id)
}

/// Convenience for creating default node options for a n-party network.
/// Customize n_triples / n_random_shares / instance_id as needed at callsite.
pub fn default_node_opts(
    instance_id: u64,
    n_triples: usize,
    n_random_shares: usize,
) -> HoneyBadgerMPCNodeOpts {
    honeybadger_node_opts(
        DEFAULT_MIN_PARTIES,
        DEFAULT_THRESHOLD,
        n_triples,
        n_random_shares,
        instance_id,
    )
    .expect("default_node_opts should never fail with valid defaults")
}

/// Build HoneyBadger node options, deriving ancillary preprocessing counts from existing inputs.
/// Requests no random bits / integers (use [`honeybadger_node_opts_with_truncation`] for
/// programs that need fixed-point truncation preprocessing).
pub fn honeybadger_node_opts(
    n_parties: usize,
    threshold: usize,
    n_triples: usize,
    n_random_shares: usize,
    instance_id: u64,
) -> Result<HoneyBadgerMPCNodeOpts, String> {
    honeybadger_node_opts_with_truncation(
        n_parties,
        threshold,
        n_triples,
        n_random_shares,
        0,
        0,
        instance_id,
    )
}

/// Build HoneyBadger node options with explicit truncation-preprocessing counts
/// (`n_randbit` random bits, `n_prandint` random integers) for fixed-point
/// division/multiplication. Note: RandBit generation consumes one random share
/// per bit, so callers should already have folded that cost into
/// `n_random_shares`. The degree-`2t` zero shares it also consumes are sized
/// from `n_randbit` by the protocol itself.
pub fn honeybadger_node_opts_with_truncation(
    n_parties: usize,
    threshold: usize,
    n_triples: usize,
    n_random_shares: usize,
    n_randbit: usize,
    n_prandint: usize,
    instance_id: u64,
) -> Result<HoneyBadgerMPCNodeOpts, String> {
    validate_honeybadger_topology(n_parties, threshold)?;

    // The PRandInt mask width is derived from this precision, so it must cover
    // the widest fixed-point value the VM feeds into truncation.
    let precision = FixedPointPrecision::new(
        DEFAULT_FIXED_POINT_TOTAL_BITS,
        DEFAULT_FIXED_POINT_FRACTIONAL_BITS,
    );

    let mut opts = HoneyBadgerMPCNodeOpts::new(
        n_parties,
        threshold,
        honeybadger_protocol_instance_id(instance_id),
        precision,
        MIN_STATISTICAL_SECURITY,
        honeybadger_protocol_timeout(),
    )
    .map_err(|e| format!("Failed to create HoneyBadger node options: {:?}", e))?;

    // The VM sizes pools explicitly rather than declaring an operation
    // workload, so the counts go into `extra_demand`, which
    // `run_preprocessing` tops up to as absolute targets. RandBit's MulPub
    // squaring consumes one degree-2t zero share per bit.
    opts.extra_demand = PreprocDemand {
        triples: n_triples,
        random_shares: n_random_shares,
        randbit: n_randbit,
        prandint: n_prandint,
        zero_shares: n_randbit,
        ..PreprocDemand::default()
    };
    Ok(opts)
}

/// Declare a program's width-specific secret operations (comparisons,
/// equality tests, secret divisions) on HoneyBadger node options, so
/// `run_preprocessing` generates their material - PreMulC bundles at each
/// width, inverse pairs, random bits and integers - in the preprocessing phase.
/// Without this, the first such operation generates its material in the middle
/// of execution.
pub fn declare_secret_op_demand(
    opts: &mut HoneyBadgerMPCNodeOpts,
    ops: &[SecretOpCount],
) -> Result<(), String> {
    for op in ops {
        let bit_len = usize::try_from(op.bit_len)
            .map_err(|_| format!("secret op width {} does not fit usize", op.bit_len))?;
        let frac_bits = usize::try_from(op.frac_bits)
            .map_err(|_| format!("secret op precision {} does not fit usize", op.frac_bits))?;
        let count = usize::try_from(op.count)
            .map_err(|_| format!("secret op count {} does not fit usize", op.count))?;
        match op.kind {
            SecretOpKind::Ltz => opts.add_ltz_ops(bit_len, count),
            SecretOpKind::Eqz => opts.add_eqz_ops(bit_len, count),
            SecretOpKind::FpDiv => opts.add_fpdiv_ops(bit_len, frac_bits, count),
        }
    }
    Ok(())
}

fn validate_honeybadger_topology(n_parties: usize, threshold: usize) -> Result<(), String> {
    MpcBackendKind::HoneyBadger
        .validate_party_count(n_parties)
        .map_err(|error| error.to_string())?;
    let required = threshold
        .checked_mul(3)
        .and_then(|value| value.checked_add(1))
        .ok_or_else(|| format!("HoneyBadger threshold {threshold} is too large"))?;
    if n_parties < required {
        return Err(format!(
            "HoneyBadger requires n_parties ({n_parties}) >= 3 * threshold ({threshold}) + 1 ({required})"
        ));
    }
    Ok(())
}

/// Network envelope used on QUIC to distinguish control messages (like handshakes)
/// from protocol payloads. If deserialization of this wrapper fails on receive,
/// the consumer must treat the bytes as a raw HoneyBadger WrappedMessage payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetEnvelope {
    /// Binary encoded handshake used for future extensibility. Current QUIC impl
    /// still uses a text-line handshake on the first stream, but we support this
    /// for forward-compatibility.
    Handshake { role: String, id: usize },
    /// Raw HoneyBadger message bytes (bincode of WrappedMessage from mpc crate).
    HoneyBadger(Vec<u8>),
}

impl NetEnvelope {
    pub fn serialize(&self) -> Vec<u8> {
        bincode::serialize(self).expect("envelope serialization should not fail")
    }

    pub fn try_deserialize(bytes: &[u8]) -> Result<Self, bincode::Error> {
        bincode::deserialize(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honeybadger_node_opts_accepts_full_width_vm_instance_ids() {
        honeybadger_node_opts(5, 1, 0, 0, u64::from(u32::MAX) + 1)
            .expect("full-width VM instance ids must be projected into the protocol domain");
    }

    #[test]
    fn honeybadger_node_opts_requires_bft_topology() {
        let err = honeybadger_node_opts(4, 1, 0, 0, 1)
            .expect_err("HoneyBadger must reject fewer than five parties");
        assert!(
            err.contains("HoneyBadger requires at least 5 parties (got 4)"),
            "unexpected error: {err}"
        );

        honeybadger_node_opts(5, 1, 0, 0, 1)
            .expect("five parties should be accepted for HoneyBadger at threshold one");
    }

    #[test]
    fn honeybadger_protocol_instance_id_is_stable() {
        let instance_id = u64::MAX - 9;

        assert_eq!(
            honeybadger_protocol_instance_id(instance_id),
            honeybadger_protocol_instance_id(instance_id)
        );
    }

    #[test]
    fn truncation_opts_mask_covers_fixed_point_width() {
        let opts = honeybadger_node_opts_with_truncation(5, 1, 16, 18, 16, 1, 1).unwrap();

        assert_eq!(opts.precision.k(), DEFAULT_FIXED_POINT_TOTAL_BITS);
        assert_eq!(opts.precision.f(), DEFAULT_FIXED_POINT_FRACTIONAL_BITS);
        assert_eq!(opts.statistical_security, MIN_STATISTICAL_SECURITY);
        assert_eq!(opts.extra_demand.zero_shares, opts.extra_demand.randbit);
        assert_eq!(
            opts.mask_bits(),
            2 * DEFAULT_FIXED_POINT_TOTAL_BITS - DEFAULT_FIXED_POINT_FRACTIONAL_BITS
                + MIN_STATISTICAL_SECURITY
        );
    }
}
