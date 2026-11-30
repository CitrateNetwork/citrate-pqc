//! L9-WP22: `fips_build_reports_fips_mode` (only built by the `fips-spike` CI job).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, NamedGroup, RootCertStore};
use std::sync::Arc;

fn tls13_client(provider: CryptoProvider) -> ClientConfig {
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 under the FIPS provider")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
}

#[test]
fn fips_build_reports_fips_mode() {
    aws_lc_rs::try_fips_mode().expect("the AWS-LC FIPS module is in FIPS mode (power-on self tests passed)");
    let provider = rustls::crypto::default_fips_provider();
    assert!(provider.fips(), "default_fips_provider reports FIPS");
    assert!(tls13_client(provider).fips(), "a TLS 1.3 ClientConfig on it reports FIPS");
}

#[test]
fn fips_provider_key_exchange_groups_recorded() {
    let provider = rustls::crypto::default_fips_provider();
    let groups: Vec<(NamedGroup, bool)> = provider.kx_groups.iter().map(|g| (g.name(), g.fips())).collect();
    // Recorded in the job log for the WP22 result.
    println!("fips provider kx groups (name, fips): {groups:?}");
    assert!(!groups.is_empty());
}

/// The owner rule needs X25519MLKEM768 first on every TLS link. rustls 0.23.46's FIPS provider
/// offers it (and counts it as FIPS: ML-KEM-768 is the approved part) but after P-256 and P-384
/// (spike run 1, all platforms that built). The remedy is configuration: the same FIPS groups with
/// the hybrid moved first. This checks that such a provider still reports FIPS end to end.
#[test]
fn fips_provider_with_x25519mlkem768_first_stays_fips() {
    let mut provider = rustls::crypto::default_fips_provider();
    let at = provider
        .kx_groups
        .iter()
        .position(|g| g.name() == NamedGroup::X25519MLKEM768)
        .expect("X25519MLKEM768 offered by the FIPS provider");
    println!("default FIPS position of X25519MLKEM768: {at}");
    let hybrid = provider.kx_groups.remove(at);
    assert!(hybrid.fips(), "the hybrid group counts as FIPS");
    provider.kx_groups.insert(0, hybrid);
    assert!(provider.fips(), "reordered provider reports FIPS");
    let cfg = tls13_client(provider);
    assert!(cfg.fips(), "TLS 1.3 ClientConfig on it reports FIPS");
    assert_eq!(cfg.crypto_provider().kx_groups[0].name(), NamedGroup::X25519MLKEM768);
}
