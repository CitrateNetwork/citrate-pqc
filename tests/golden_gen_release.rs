//! One-shot writer for `golden/release-update-v1.json` (L9-WP18 part 3c).
//!
//! Ignored by default, like `golden_gen_sig.rs`: written once, never regenerated, only verified
//! (`release_update::golden_update_v1_*`, and Citrate Core's `update_pq_sig` tests read a copy).
//! It freezes the Core update message and one dual signature over it, made with FIXED TEST keys
//! (seeds below; never release keys). Run only with
//! `CITRATE_PQC_WRITE_GOLDEN=1 cargo test --all-features --test golden_gen_release -- --ignored`.
#![cfg(feature = "sign")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::release::{self, UPDATE_ALG, UPDATE_DOMAIN};
use citrate_pqc::sig::{self, PqSigAlg, PqSigningKey};
use rand_core::OsRng;
use sha2::{Digest, Sha512};

#[test]
#[ignore = "writes the frozen golden file; run once by hand"]
fn write_release_golden_file() {
    assert_eq!(
        std::env::var("CITRATE_PQC_WRITE_GOLDEN").as_deref(),
        Ok("1"),
        "refusing to overwrite goldens without CITRATE_PQC_WRITE_GOLDEN=1"
    );
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("golden/release-update-v1.json");
    assert!(
        !path.exists(),
        "golden/release-update-v1.json is frozen; never regenerate it"
    );

    // FIXED TEST keys, public in this file on purpose: never use them for a release.
    let ed_seed = [0x11u8; 32];
    let (pq, pq_pk) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &[0x22u8; 32]).unwrap();
    let version = "0.6.0";
    let target = "darwin-aarch64";
    let artifact = b"citrate release golden artifact v1 (not a real build)";
    let sha512: [u8; 64] = Sha512::digest(artifact).into();
    let msg = release::update_message(version, target, &sha512).unwrap();
    let d = release::sign_update(&ed_seed, &pq, version, target, &sha512, &mut OsRng).unwrap();
    let v = serde_json::json!({
        "format": "citrate-core update dual signature v1 (P-RELEASE)",
        "note": "format fixture written once by tests/golden_gen_release.rs with FIXED TEST keys; never regenerate, never a release key",
        "domain": hex::encode(UPDATE_DOMAIN),
        "alg": UPDATE_ALG,
        "version": version,
        "target": target,
        "artifact": hex::encode(artifact),
        "sha512": hex::encode(sha512),
        "msg": hex::encode(&msg),
        "ed25519_pk": hex::encode(sig::ed25519_public_key(&ed_seed)),
        "ml_dsa_65_pk": hex::encode(&pq_pk),
        "classical_ed25519": hex::encode(d.classical_ed25519),
        "pq": hex::encode(&d.pq),
    });
    std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

/// One-shot writer for `golden/release-catalog-v1.json` (same rules and FIXED TEST keys).
#[test]
#[ignore = "writes the frozen golden file; run once by hand"]
fn write_release_catalog_golden_file() {
    assert_eq!(
        std::env::var("CITRATE_PQC_WRITE_GOLDEN").as_deref(),
        Ok("1"),
        "refusing to overwrite goldens without CITRATE_PQC_WRITE_GOLDEN=1"
    );
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("golden/release-catalog-v1.json");
    assert!(
        !path.exists(),
        "golden/release-catalog-v1.json is frozen; never regenerate it"
    );

    // FIXED TEST keys, public in this file on purpose: never use them for a release.
    let ed_seed = [0x33u8; 32];
    let (pq, pq_pk) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &[0x44u8; 32]).unwrap();
    let catalog = "store";
    let bytes =
        br#"{"sequence":1,"listings":[],"note":"citrate catalog golden v1 (not a real catalog)"}"#;
    let sha512: [u8; 64] = Sha512::digest(bytes).into();
    let msg = release::catalog_message(catalog, &sha512).unwrap();
    let d = release::sign_catalog(&ed_seed, &pq, catalog, &sha512, &mut OsRng).unwrap();
    let v = serde_json::json!({
        "format": "citrate-core catalog dual signature v1 (P-RELEASE)",
        "note": "format fixture written once by tests/golden_gen_release.rs with FIXED TEST keys; never regenerate, never a release key",
        "domain": hex::encode(release::CATALOG_DOMAIN),
        "alg": UPDATE_ALG,
        "catalog": catalog,
        "bytes": hex::encode(bytes),
        "sha512": hex::encode(sha512),
        "msg": hex::encode(&msg),
        "ed25519_pk": hex::encode(sig::ed25519_public_key(&ed_seed)),
        "ml_dsa_65_pk": hex::encode(&pq_pk),
        "classical_ed25519": hex::encode(d.classical_ed25519),
        "pq": hex::encode(&d.pq),
    });
    std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}
