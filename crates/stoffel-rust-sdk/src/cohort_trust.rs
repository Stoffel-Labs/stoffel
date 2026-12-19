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
//!
//! # Addressing the coordinator and nodes
//!
//! Coordinator and node endpoints (`--off-chain-coord`, `--servers`) are `host:port`. With a
//! pinned root, every dialed host must be a DNS name, and the server's certificate must carry
//! that name: the name check is what tells one cohort member from another, and cohort
//! certificates name their servers by DNS name. IP addresses (`10.0.0.5:16180`,
//! `[::1]:16180`) are accepted only when self-signed certificates are allowed, that is with
//! `--allow-self-signed-cohort`, or with neither flag when every endpoint is loopback. Bind
//! addresses (`--rpc-bind`, `--bind`) are unaffected and stay IP addresses.
//!
//! This is independent of the key pins: whatever the trust, a process also checks that the
//! coordinator holds the key of `--coord-cert` and that a node holds one of the roster's.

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

/// Whether `host` (optionally in `[...]`) is an IP address literal rather than a DNS name.
pub fn is_ip_literal(host: &str) -> bool {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
        .parse::<IpAddr>()
        .is_ok()
}

/// Parses a coordinator or node endpoint: `dns-name:port`, `ipv4:port` or `[ipv6]:port`.
///
/// Returns the host (without IPv6 brackets) and the port. Nothing is resolved.
pub fn parse_endpoint(endpoint: &str) -> Result<(String, u16), String> {
    let endpoint = endpoint.trim();
    let (host, port) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| format!("endpoint '{endpoint}' must be host:port"))?;
    let port = port
        .parse::<u16>()
        .map_err(|error| format!("endpoint '{endpoint}' has an invalid port: {error}"))?;
    let host = match host.strip_prefix('[') {
        Some(rest) => rest
            .strip_suffix(']')
            .filter(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok())
            .ok_or_else(|| format!("endpoint '{endpoint}' has an invalid [IPv6] host"))?,
        None if host.contains(':') => {
            return Err(format!(
                "endpoint '{endpoint}': write IPv6 hosts in brackets, e.g. [::1]:16180"
            ))
        }
        None => host,
    };
    if host.is_empty() {
        return Err(format!("endpoint '{endpoint}' has an empty host"));
    }
    if !is_ip_literal(host) && rustls::pki_types::ServerName::try_from(host).is_err() {
        return Err(format!("endpoint '{endpoint}' has an invalid DNS name"));
    }
    Ok((host.to_owned(), port))
}

/// Why no [`CohortTrust`] can be resolved. Displays as the CLI's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CohortTrustError {
    /// A CA root and the self-signed opt-in are both given.
    Conflict,
    /// With a pinned root, this dialed host is an IP address.
    IpAddress(String),
    /// Neither setting is given, and this endpoint is not loopback.
    Unchosen(String),
}

impl std::fmt::Display for CohortTrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict => write!(
                f,
                "{COHORT_CA_ROOT_FLAG} and {ALLOW_SELF_SIGNED_COHORT_FLAG} are mutually exclusive"
            ),
            Self::IpAddress(ip) => write!(
                f,
                "coordinator/node endpoint '{ip}' is an IP address: with {COHORT_CA_ROOT_FLAG}, \
                 address the coordinator and nodes by the DNS names their certificates carry \
                 (IP addresses are allowed only with {ALLOW_SELF_SIGNED_COHORT_FLAG})"
            ),
            Self::Unchosen(remote) => write!(
                f,
                "non-loopback coordinator/node endpoint '{remote}' requires \
                 {COHORT_CA_ROOT_FLAG} <path> to authenticate peers \
                 (or {ALLOW_SELF_SIGNED_COHORT_FLAG} for local development only)"
            ),
        }
    }
}

/// Resolves the cohort trust policy from the explicit settings and this process's endpoints:
/// the coordinator/node hosts it `dialed`, and the addresses it `bound` as a server.
///
/// - Both a CA root and the self-signed opt-in: error (contradictory).
/// - A CA root: [`CohortTrust::PinnedRoot`], provided every dialed host is a DNS name.
/// - The self-signed opt-in: [`CohortTrust::DevSelfSigned`].
/// - Neither: `DevSelfSigned` if every endpoint is loopback, otherwise an error.
pub fn resolve_cohort_trust<'a>(
    cohort_ca_root: Option<CertificateDer<'static>>,
    allow_self_signed_cohort: bool,
    dialed: impl IntoIterator<Item = &'a str>,
    bound: impl IntoIterator<Item = &'a str>,
) -> Result<CohortTrust, CohortTrustError> {
    let mut dialed = dialed.into_iter();
    match (cohort_ca_root, allow_self_signed_cohort) {
        (Some(_), true) => Err(CohortTrustError::Conflict),
        (Some(root), false) => match dialed.find(|host| is_ip_literal(host)) {
            None => Ok(CohortTrust::PinnedRoot(root)),
            Some(ip) => Err(CohortTrustError::IpAddress(ip.to_owned())),
        },
        (None, true) => Ok(CohortTrust::DevSelfSigned),
        (None, false) => match dialed.chain(bound).find(|host| !is_loopback_host(host)) {
            None => Ok(CohortTrust::DevSelfSigned),
            Some(remote) => Err(CohortTrustError::Unchosen(remote.to_owned())),
        },
    }
}

/// Resolves the cohort trust policy from `--cohort-ca-root` / `--allow-self-signed-cohort` in
/// raw CLI arguments (both `--flag value` and `--flag=value` forms).
pub fn cohort_trust_from_args<'a>(
    raw_args: &[String],
    dialed: impl IntoIterator<Item = &'a str>,
    bound: impl IntoIterator<Item = &'a str>,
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
    resolve_cohort_trust(root, allow_self_signed, dialed, bound).map_err(|error| error.to_string())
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

    const NONE: [&str; 0] = [];

    #[test]
    fn explicit_settings_win_and_conflict() {
        assert!(matches!(
            resolve_cohort_trust(Some(root()), false, ["coord.cohort.internal"], ["0.0.0.0"]),
            Ok(CohortTrust::PinnedRoot(_))
        ));
        assert!(matches!(
            resolve_cohort_trust(None, true, ["10.0.0.5"], ["0.0.0.0"]),
            Ok(CohortTrust::DevSelfSigned)
        ));
        assert!(resolve_cohort_trust(Some(root()), true, ["localhost"], NONE).is_err());
    }

    #[test]
    fn pinned_root_requires_dns_names_for_dialed_hosts() {
        for ip in ["10.0.0.5", "127.0.0.1", "::1", "[::1]"] {
            let error = resolve_cohort_trust(Some(root()), false, ["party-0", ip], NONE)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(ip) && error.contains(ALLOW_SELF_SIGNED_COHORT_FLAG),
                "{error}"
            );
        }
        // Bind addresses stay IP addresses.
        assert!(matches!(
            resolve_cohort_trust(Some(root()), false, ["localhost"], ["0.0.0.0", "127.0.0.1"]),
            Ok(CohortTrust::PinnedRoot(_))
        ));
    }

    #[test]
    fn unset_defaults_to_dev_only_for_loopback() {
        assert!(matches!(
            resolve_cohort_trust(None, false, ["127.0.0.1", "localhost"], ["127.0.0.1"]),
            Ok(CohortTrust::DevSelfSigned)
        ));
        let error = resolve_cohort_trust(None, false, ["127.0.0.1", "10.0.0.5"], NONE)
            .unwrap_err()
            .to_string();
        assert!(error.contains("10.0.0.5") && error.contains(COHORT_CA_ROOT_FLAG));
        // A non-loopback bind address also requires an explicit choice.
        let error = resolve_cohort_trust(None, false, ["127.0.0.1"], ["0.0.0.0"])
            .unwrap_err()
            .to_string();
        assert!(error.contains("0.0.0.0"), "{error}");
    }

    #[test]
    fn parses_endpoints() {
        assert_eq!(
            parse_endpoint("party-0:16180").unwrap(),
            ("party-0".to_owned(), 16180)
        );
        assert_eq!(
            parse_endpoint(" node1.cohort.example.com:443 ").unwrap(),
            ("node1.cohort.example.com".to_owned(), 443)
        );
        assert_eq!(
            parse_endpoint("10.0.0.5:16180").unwrap(),
            ("10.0.0.5".to_owned(), 16180)
        );
        assert_eq!(
            parse_endpoint("[::1]:16180").unwrap(),
            ("::1".to_owned(), 16180)
        );
        for invalid in [
            "party-0",
            "party-0:",
            "party-0:99999",
            ":16180",
            "::1:16180",
            "[party-0]:16180",
            "bad host:16180",
        ] {
            assert!(parse_endpoint(invalid).is_err(), "{invalid}");
        }
        assert!(is_ip_literal("10.0.0.5") && is_ip_literal("[::1]"));
        assert!(!is_ip_literal("party-0") && !is_ip_literal("localhost"));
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
            cohort_trust_from_args(&args(&["--allow-self-signed-cohort"]), ["10.0.0.5"], NONE),
            Ok(CohortTrust::DevSelfSigned)
        ));
        assert!(cohort_trust_from_args(&args(&[]), ["10.0.0.5"], NONE).is_err());
        assert!(cohort_trust_from_args(&args(&["--cohort-ca-root"]), ["localhost"], NONE).is_err());
        assert!(cohort_trust_from_args(
            &args(&["--cohort-ca-root=/nonexistent/root.pem"]),
            ["localhost"],
            NONE
        )
        .unwrap_err()
        .contains("/nonexistent/root.pem"));
    }
}
