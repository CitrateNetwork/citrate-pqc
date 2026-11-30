//! L9-WP18 part 3c: the Core update message and its dual signature, frozen by
//! `golden/release-update-v1.json` (written once by `golden_gen_release.rs`; Citrate Core's
//! `update_pq_sig` tests verify a byte-identical copy). If this fails, every update signature
//! already issued would stop verifying in the field.
#![cfg(feature = "sign")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::release::{self, UPDATE_ALG, UPDATE_DOMAIN};
use citrate_pqc::sig::{self, DualPolicy, DualSignature, PqSigAlg, PqSigningKey};
use citrate_pqc::PqcError;
use common::{read_golden, unhex, unhex_n};
use rand_core::OsRng;
use sha2::{Digest, Sha512};

struct Golden {
    version: String,
    target: String,
    sha512: [u8; 64],
    msg: Vec<u8>,
    ed_pk: [u8; 32],
    pq_pk: Vec<u8>,
    sig: DualSignature,
}

fn golden() -> Golden {
    let g: serde_json::Value =
        serde_json::from_str(&read_golden("release-update-v1.json")).unwrap();
    let s = |k: &str| g[k].as_str().unwrap().to_string();
    assert_eq!(unhex(&s("domain")), UPDATE_DOMAIN, "the domain is frozen");
    assert_eq!(s("alg"), UPDATE_ALG);
    let artifact = unhex(&s("artifact"));
    let sha512: [u8; 64] = unhex_n(&s("sha512"));
    assert_eq!(<[u8; 64]>::from(Sha512::digest(&artifact)), sha512);
    Golden {
        version: s("version"),
        target: s("target"),
        sha512,
        msg: unhex(&s("msg")),
        ed_pk: unhex_n(&s("ed25519_pk")),
        pq_pk: unhex(&s("ml_dsa_65_pk")),
        sig: DualSignature {
            classical_ed25519: unhex_n(&s("classical_ed25519")),
            pq_alg: PqSigAlg::MlDsa65,
            pq: unhex(&s("pq")),
        },
    }
}

#[test]
fn golden_update_v1_message_is_frozen() {
    let g = golden();
    assert_eq!(
        release::update_message(&g.version, &g.target, &g.sha512).unwrap(),
        g.msg
    );
}

#[test]
fn golden_update_v1_signature_verifies_and_binds_every_field() {
    let g = golden();
    sig::verify_dual(
        DualPolicy::RequireBoth,
        &g.msg,
        &g.sig,
        &g.ed_pk,
        Some(&g.pq_pk),
    )
    .unwrap();
    // Another version, target or artifact digest: the same signature fails.
    let mut other_sha = g.sha512;
    other_sha[0] ^= 1;
    for m in [
        release::update_message("0.6.1", &g.target, &g.sha512).unwrap(),
        release::update_message(&g.version, "windows-x86_64", &g.sha512).unwrap(),
        release::update_message(&g.version, &g.target, &other_sha).unwrap(),
    ] {
        assert!(sig::verify_dual(
            DualPolicy::RequireBoth,
            &m,
            &g.sig,
            &g.ed_pk,
            Some(&g.pq_pk)
        )
        .is_err());
    }
}

#[test]
fn the_golden_keys_are_the_fixed_test_seeds() {
    // The golden was made with FIXED TEST keys (never release keys): reloading those seeds gives
    // the golden's public keys, and a fresh signature with them verifies too.
    let g = golden();
    let ed_seed = [0x11u8; 32];
    let (pq, pq_pk) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &[0x22u8; 32]).unwrap();
    assert_eq!(sig::ed25519_public_key(&ed_seed), g.ed_pk);
    assert_eq!(pq_pk, g.pq_pk);
    let d =
        release::sign_update(&ed_seed, &pq, &g.version, &g.target, &g.sha512, &mut OsRng).unwrap();
    sig::verify_dual(
        DualPolicy::RequireBoth,
        &g.msg,
        &d,
        &g.ed_pk,
        Some(&g.pq_pk),
    )
    .unwrap();
}

#[test]
fn update_message_refuses_an_empty_version_or_target() {
    assert!(matches!(
        release::update_message("", "linux-x86_64", &[0u8; 64]),
        Err(PqcError::Policy(_))
    ));
    assert!(matches!(
        release::update_message("0.6.0", "", &[0u8; 64]),
        Err(PqcError::Policy(_))
    ));
}

#[test]
fn sign_update_refuses_a_non_ml_dsa_key() {
    let (slh, _) = PqSigningKey::generate(PqSigAlg::SlhDsaSha2_128s, &mut OsRng).unwrap();
    let r = release::sign_update(
        &[1u8; 32],
        &slh,
        "0.6.0",
        "linux-x86_64",
        &[0u8; 64],
        &mut OsRng,
    );
    assert!(matches!(r, Err(PqcError::Policy(_))));
}

#[test]
fn golden_catalog_v1_is_frozen_and_binds_the_catalog_name() {
    let g: serde_json::Value =
        serde_json::from_str(&read_golden("release-catalog-v1.json")).unwrap();
    let s = |k: &str| g[k].as_str().unwrap().to_string();
    assert_eq!(
        unhex(&s("domain")),
        release::CATALOG_DOMAIN,
        "the domain is frozen"
    );
    let bytes = unhex(&s("bytes"));
    let sha512: [u8; 64] = unhex_n(&s("sha512"));
    assert_eq!(<[u8; 64]>::from(Sha512::digest(&bytes)), sha512);
    let msg = release::catalog_message(&s("catalog"), &sha512).unwrap();
    assert_eq!(msg, unhex(&s("msg")));
    let ed_pk: [u8; 32] = unhex_n(&s("ed25519_pk"));
    let pq_pk = unhex(&s("ml_dsa_65_pk"));
    let d = DualSignature {
        classical_ed25519: unhex_n(&s("classical_ed25519")),
        pq_alg: PqSigAlg::MlDsa65,
        pq: unhex(&s("pq")),
    };
    sig::verify_dual(DualPolicy::RequireBoth, &msg, &d, &ed_pk, Some(&pq_pk)).unwrap();
    // The same signature does not verify as the other catalog, or as an update.
    let other = release::catalog_message("components", &sha512).unwrap();
    assert!(sig::verify_dual(DualPolicy::RequireBoth, &other, &d, &ed_pk, Some(&pq_pk)).is_err());
    let upd = release::update_message("store", "catalog", &sha512).unwrap();
    assert!(sig::verify_dual(DualPolicy::RequireBoth, &upd, &d, &ed_pk, Some(&pq_pk)).is_err());
    // The golden keys are the fixed test seeds; a fresh sign_catalog verifies too.
    let (pq, pk2) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &[0x44u8; 32]).unwrap();
    assert_eq!(pk2, pq_pk);
    assert_eq!(sig::ed25519_public_key(&[0x33u8; 32]), ed_pk);
    let d2 = release::sign_catalog(&[0x33u8; 32], &pq, &s("catalog"), &sha512, &mut OsRng).unwrap();
    sig::verify_dual(DualPolicy::RequireBoth, &msg, &d2, &ed_pk, Some(&pq_pk)).unwrap();
}

#[test]
fn catalog_message_refuses_an_unnamed_catalog_and_sign_catalog_a_non_ml_dsa_key() {
    assert!(matches!(
        release::catalog_message("", &[0u8; 64]),
        Err(PqcError::Policy(_))
    ));
    let (slh, _) = PqSigningKey::generate(PqSigAlg::SlhDsaSha2_128s, &mut OsRng).unwrap();
    let r = release::sign_catalog(&[1u8; 32], &slh, "store", &[0u8; 64], &mut OsRng);
    assert!(matches!(r, Err(PqcError::Policy(_))));
}
