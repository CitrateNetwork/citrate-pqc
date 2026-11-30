//! L9-WP18 part 3a: the release signing key loaded from its seed (key ceremony) matches NIST.
//!
//! Data sources (Rule 7), upstream commit and SHA-256 in `vectors/SOURCES.md`: NIST ACVP-Server
//! `ML-DSA-keyGen-FIPS204` (seed xi -> pk, the ML-DSA-65 group) and `SLH-DSA-keyGen-FIPS205`
//! (SK.seed, SK.prf, PK.seed -> pk, the SLH-DSA-SHA2-128s group). `PqSigningKey::from_seed`
//! must give the ACVP public key for every case, and a key loaded from a seed must sign so that
//! `verify_dual` accepts under that public key.
#![cfg(feature = "sign")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::sig::{self, DualPolicy, PqSigAlg, PqSigningKey};
use common::{read_vector, unhex};
use rand_core::OsRng;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Acvp {
    test_groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    parameter_set: String,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    tc_id: u32,
    seed: Option<String>,
    sk_seed: Option<String>,
    sk_prf: Option<String>,
    pk_seed: Option<String>,
    pk: String,
}

fn cases(file: &str, set: &str) -> Vec<Case> {
    let f: Acvp = serde_json::from_str(&read_vector(file)).unwrap();
    let mut out = Vec::new();
    for g in f.test_groups {
        assert_eq!(g.parameter_set, set);
        out.extend(g.tests);
    }
    assert!(!out.is_empty(), "{file} has cases");
    out
}

fn check_signs(key: &PqSigningKey, pk: &[u8]) {
    let ed_seed = [7u8; 32];
    let ed_pk = sig::ed25519_public_key(&ed_seed);
    let msg = b"citrate release artifact";
    let d = sig::sign_dual(&ed_seed, key, msg, &mut OsRng).unwrap();
    sig::verify_dual(DualPolicy::RequireBoth, msg, &d, &ed_pk, Some(pk)).unwrap();
}

#[test]
fn mldsa65_from_seed_matches_acvp_keygen() {
    let cases = cases("acvp/keyGen-ML-DSA-65.json", "ML-DSA-65");
    for t in &cases {
        let seed = unhex(t.seed.as_deref().expect("seed"));
        let (key, pk) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &seed).unwrap();
        assert_eq!(pk, unhex(&t.pk), "tcId {}", t.tc_id);
        assert_eq!(key.public_key().unwrap(), pk, "tcId {}", t.tc_id);
        assert_eq!(key.alg(), PqSigAlg::MlDsa65);
    }
    let first = &cases[0];
    let (key, pk) =
        PqSigningKey::from_seed(PqSigAlg::MlDsa65, &unhex(first.seed.as_deref().unwrap())).unwrap();
    check_signs(&key, &pk);
}

#[test]
fn slhdsa_sha2_128s_from_seed_matches_acvp_keygen() {
    let cases = cases("acvp/keyGen-SLH-DSA-SHA2-128s.json", "SLH-DSA-SHA2-128s");
    for t in &cases {
        // The 48-byte seed layout: SK.seed || SK.prf || PK.seed (FIPS 205 slh_keygen_internal).
        let mut seed = unhex(t.sk_seed.as_deref().expect("skSeed"));
        seed.extend(unhex(t.sk_prf.as_deref().expect("skPrf")));
        seed.extend(unhex(t.pk_seed.as_deref().expect("pkSeed")));
        let (key, pk) = PqSigningKey::from_seed(PqSigAlg::SlhDsaSha2_128s, &seed).unwrap();
        assert_eq!(pk, unhex(&t.pk), "tcId {}", t.tc_id);
        assert_eq!(key.public_key().unwrap(), pk, "tcId {}", t.tc_id);
        assert_eq!(key.alg(), PqSigAlg::SlhDsaSha2_128s);
    }
    let first = &cases[0];
    let mut seed = unhex(first.sk_seed.as_deref().unwrap());
    seed.extend(unhex(first.sk_prf.as_deref().unwrap()));
    seed.extend(unhex(first.pk_seed.as_deref().unwrap()));
    let (key, pk) = PqSigningKey::from_seed(PqSigAlg::SlhDsaSha2_128s, &seed).unwrap();
    check_signs(&key, &pk);
}

#[test]
fn from_seed_refuses_a_wrong_length_or_an_all_zero_seed() {
    for (alg, len) in [(PqSigAlg::MlDsa65, 32), (PqSigAlg::SlhDsaSha2_128s, 48)] {
        for bad in [0, 1, len - 1, len + 1, 64] {
            assert!(
                PqSigningKey::from_seed(alg, &vec![0x5a; bad]).is_err(),
                "{alg:?}: a {bad}-byte seed is refused"
            );
        }
        assert!(
            PqSigningKey::from_seed(alg, &vec![0u8; len]).is_err(),
            "{alg:?}: an all-zero seed is refused (an unfilled buffer, never a ceremony key)"
        );
    }
}

#[test]
fn an_exported_seed_reloads_the_same_key() {
    for alg in [PqSigAlg::MlDsa65, PqSigAlg::SlhDsaSha2_128s] {
        let (key, pk) = PqSigningKey::generate(alg, &mut OsRng).unwrap();
        let seed = key.export_seed();
        let (again, pk2) = PqSigningKey::from_seed(alg, &seed).unwrap();
        assert_eq!(pk, pk2);
        assert_eq!(again.public_key().unwrap(), pk);
        check_signs(&again, &pk);
    }
}

#[test]
fn the_key_debug_output_never_shows_the_seed() {
    let seed = [0x42u8; 32];
    let (key, _) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &seed).unwrap();
    let dbg = format!("{key:?}");
    assert!(dbg.contains("redacted"));
    assert!(!dbg.contains("42, 42") && !dbg.contains("4242"));
}
