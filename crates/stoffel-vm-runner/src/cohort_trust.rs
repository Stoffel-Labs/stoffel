//! How native mTLS endpoints authenticate each other: the coordinator, MPC nodes and clients.
//!
//! One pair of flags configures both directions of every native mTLS connection a process makes
//! or accepts:
//!
//! - `--cohort-ca-root <path>` ([`CohortTrust::PinnedRoot`]): servers (the coordinator and node
//!   RPC listeners) accept only client certificates issued under this root, and clients (end
//!   users, and nodes connecting to the coordinator) accept only server certificates issued
//!   under it that name the dialed address.
//! - `--allow-self-signed-cohort` ([`CohortTrust::DevSelfSigned`]): accept any self-signed
//!   certificate in both directions. Verifies nothing beyond key possession; local development
//!   only.
//!
//! When neither is given, a process whose endpoints (addresses it dials and addresses it binds)
//! are all loopback defaults to `DevSelfSigned` so local runs keep working, and any non-loopback
//! endpoint is a configuration error. A remote deployment never silently falls back to accepting
//! unauthenticated peers.

use rustls::pki_types::CertificateDer;
use std::net::IpAddr;
use std::path::Path;
use stoffel_mpc_coordinator_shared::self_signed_certs::parse_ca_root;

pub use stoffel_mpc_coordinator_shared::self_signed_certs::CohortTrust;

/// CLI flag naming the pinned cohort CA root certificate file (PEM or DER).
pub const COHORT_CA_ROOT_FLAG: &str = "--cohort-ca-root";
/// CLI flag opting in to accepting any self-signed coordinator, node or client certificate.
pub const ALLOW_SELF_SIGNED_COHORT_FLAG: &str = "--allow-self-signed-cohort";

/// Parses a CA root certificate given as PEM (`-----BEGIN CERTIFICATE-----`) or raw DER.
pub fn parse_cohort_ca_root(bytes: &[u8]) -> Result<CertificateDer<'static>, String> {
    parse_ca_root(bytes).map_err(|error| format!("cohort CA root: {error}"))
}

/// Reads and parses a cohort CA root certificate file (PEM or DER).
pub fn load_cohort_ca_root(path: impl AsRef<Path>) -> Result<CertificateDer<'static>, String> {
    let path = path.as_ref();
    let bytes = std::fs::read(path)
        .map_err(|error| format!("read cohort CA root {}: {error}", path.display()))?;
    parse_cohort_ca_root(&bytes)
}

/// Whether `host` (a hostname or IP literal, optionally in `[...]`) is a loopback address.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// Resolves the cohort trust policy from the explicit settings and this process's endpoints
/// (every host it dials and every address it binds).
///
/// - Both a CA root and the self-signed opt-in: error (contradictory).
/// - A CA root: [`CohortTrust::PinnedRoot`].
/// - The self-signed opt-in: [`CohortTrust::DevSelfSigned`].
/// - Neither: `DevSelfSigned` if every endpoint is loopback, otherwise an error.
pub fn resolve_cohort_trust<'a>(
    cohort_ca_root: Option<CertificateDer<'static>>,
    allow_self_signed_cohort: bool,
    endpoints: impl IntoIterator<Item = &'a str>,
) -> Result<CohortTrust, String> {
    match (cohort_ca_root, allow_self_signed_cohort) {
        (Some(_), true) => Err(format!(
            "{COHORT_CA_ROOT_FLAG} and {ALLOW_SELF_SIGNED_COHORT_FLAG} are mutually exclusive"
        )),
        (Some(root), false) => Ok(CohortTrust::PinnedRoot(root)),
        (None, true) => Ok(CohortTrust::DevSelfSigned),
        (None, false) => match endpoints.into_iter().find(|host| !is_loopback_host(host)) {
            None => Ok(CohortTrust::DevSelfSigned),
            Some(remote) => Err(format!(
                "non-loopback coordinator/node endpoint '{remote}' requires \
                 {COHORT_CA_ROOT_FLAG} <path> to authenticate peers \
                 (or {ALLOW_SELF_SIGNED_COHORT_FLAG} for local development only)"
            )),
        },
    }
}

/// Resolves the cohort trust policy from `--cohort-ca-root` / `--allow-self-signed-cohort` in
/// raw CLI arguments (both `--flag value` and `--flag=value` forms).
pub fn cohort_trust_from_args<'a>(
    raw_args: &[String],
    endpoints: impl IntoIterator<Item = &'a str>,
) -> Result<CohortTrust, String> {
    let mut ca_root_path = None;
    let mut allow_self_signed = false;
    let mut args = raw_args.iter();
    while let Some(arg) = args.next() {
        if arg == COHORT_CA_ROOT_FLAG {
            ca_root_path = Some(
                args.next()
                    .ok_or_else(|| format!("{COHORT_CA_ROOT_FLAG} requires a path"))?
                    .clone(),
            );
        } else if let Some(value) = arg
            .strip_prefix(COHORT_CA_ROOT_FLAG)
            .and_then(|rest| rest.strip_prefix('='))
        {
            ca_root_path = Some(value.to_owned());
        } else if arg == ALLOW_SELF_SIGNED_COHORT_FLAG {
            allow_self_signed = true;
        }
    }
    let root = ca_root_path.map(load_cohort_ca_root).transpose()?;
    resolve_cohort_trust(root, allow_self_signed, endpoints)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> CertificateDer<'static> {
        CertificateDer::from(vec![0x30, 0x00])
    }

    #[test]
    fn loopback_hosts_are_recognized() {
        for host in [
            "127.0.0.1",
            "127.8.9.1",
            "::1",
            "[::1]",
            "localhost",
            "LOCALHOST",
        ] {
            assert!(is_loopback_host(host), "{host}");
        }
        for host in [
            "10.0.0.5",
            "0.0.0.0",
            "coord.example.com",
            "localhost.evil.com",
        ] {
            assert!(!is_loopback_host(host), "{host}");
        }
    }

    #[test]
    fn explicit_settings_win_and_conflict() {
        assert!(matches!(
            resolve_cohort_trust(Some(root()), false, ["10.0.0.5"]),
            Ok(CohortTrust::PinnedRoot(_))
        ));
        assert!(matches!(
            resolve_cohort_trust(None, true, ["10.0.0.5"]),
            Ok(CohortTrust::DevSelfSigned)
        ));
        assert!(resolve_cohort_trust(Some(root()), true, ["127.0.0.1"]).is_err());
    }

    #[test]
    fn unset_defaults_to_dev_only_for_loopback() {
        assert!(matches!(
            resolve_cohort_trust(None, false, ["127.0.0.1", "localhost"]),
            Ok(CohortTrust::DevSelfSigned)
        ));
        let error = resolve_cohort_trust(None, false, ["127.0.0.1", "10.0.0.5"]).unwrap_err();
        assert!(error.contains("10.0.0.5") && error.contains(COHORT_CA_ROOT_FLAG));
    }

    #[test]
    fn parses_pem_and_der_roots() {
        let cert = rcgen::generate_simple_self_signed(vec!["ca".to_owned()])
            .unwrap()
            .cert;
        let der = cert.der().to_vec();
        assert_eq!(parse_cohort_ca_root(&der).unwrap().as_ref(), der.as_slice());
        assert_eq!(
            parse_cohort_ca_root(cert.pem().as_bytes())
                .unwrap()
                .as_ref(),
            der.as_slice()
        );
        assert!(parse_cohort_ca_root(b"").is_err());
        assert!(parse_cohort_ca_root(b"-----BEGIN CERTIFICATE-----\nnot base64").is_err());
    }

    #[test]
    fn reads_flags_from_raw_args() {
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(matches!(
            cohort_trust_from_args(&args(&["--allow-self-signed-cohort"]), ["10.0.0.5"]),
            Ok(CohortTrust::DevSelfSigned)
        ));
        assert!(cohort_trust_from_args(&args(&[]), ["10.0.0.5"]).is_err());
        assert!(cohort_trust_from_args(&args(&["--cohort-ca-root"]), ["127.0.0.1"]).is_err());
        assert!(cohort_trust_from_args(
            &args(&["--cohort-ca-root=/nonexistent/root.pem"]),
            ["127.0.0.1"]
        )
        .unwrap_err()
        .contains("/nonexistent/root.pem"));
    }
}
