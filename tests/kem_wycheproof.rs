//! Wycheproof X25519 vectors (C2SP/wycheproof `testvectors_v1/x25519_test.json`,
//! source and SHA-256 in `vectors/SOURCES.md`) and the X-Wing handling of
//! low-order X25519 points.
//!
//! X-Wing (draft-connolly-cfrg-xwing-kem) uses plain RFC 7748 X25519 and does not
//! reject an all-zero X25519 output: `ct_X` and `pk_X` are hashed into the
//! combiner and the ML-KEM-768 secret keeps the result secret. So the rule this
//! crate follows is "handled, never rejected, never a panic": a low-order point
//! yields a well-defined 32-byte secret that still depends on the ML-KEM part.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::hazmat;
use citrate_pqc::kem::{self, HybridPublicKey, KemCiphertext, CIPHERTEXT_LEN, PUBLIC_KEY_LEN};
use common::{read_vector, unhex_n, FixedRng};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WycheFile {
    algorithm: String,
    number_of_tests: usize,
    test_groups: Vec<WycheGroup>,
}

#[derive(Deserialize)]
struct WycheGroup {
    curve: String,
    tests: Vec<WycheCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WycheCase {
    tc_id: u32,
    flags: Vec<String>,
    public: String,
    private: String,
    shared: String,
    result: String,
}

fn load() -> WycheFile {
    serde_json::from_str(&read_vector("wycheproof/x25519_test.json")).unwrap()
}

#[test]
fn x25519_vectors() {
    let f = load();
    assert_eq!(f.algorithm, "XDH");
    let mut n = 0usize;
    for g in &f.test_groups {
        assert_eq!(g.curve, "curve25519");
        for t in &g.tests {
            // Every case in this file is "valid" or "acceptable": RFC 7748 defines
            // the output for all of them (including low-order and non-canonical u).
            assert!(
                t.result == "valid" || t.result == "acceptable",
                "tc {}",
                t.tc_id
            );
            let k: [u8; 32] = unhex_n(&t.private);
            let u: [u8; 32] = unhex_n(&t.public);
            let out = hazmat::x25519(&k, &u);
            assert_eq!(
                hex::encode(out.as_slice()),
                t.shared,
                "tc {} {:?}",
                t.tc_id,
                t.flags
            );
            n += 1;
        }
    }
    assert_eq!(n, f.number_of_tests);
    assert_eq!(n, 518);
}

fn low_order_points() -> Vec<[u8; 32]> {
    let f = load();
    let mut pts: Vec<[u8; 32]> = f
        .test_groups
        .iter()
        .flat_map(|g| g.tests.iter())
        .filter(|t| t.shared == "00".repeat(32))
        .map(|t| unhex_n(&t.public))
        .collect();
    pts.sort();
    pts.dedup();
    assert!(pts.len() >= 10, "the file carries the low-order points");
    pts
}

#[test]
fn xwing_low_order_ct_x_is_handled() {
    let (sk, pk) = kem::from_seed(&[0x42u8; 32]);
    let mut rng = FixedRng::new(&[0x17u8; 64]);
    let (ct, honest) = kem::encapsulate(&pk, &mut rng).unwrap();
    for p in low_order_points() {
        let mut bytes = *ct.as_bytes();
        bytes[CIPHERTEXT_LEN - 32..].copy_from_slice(&p);
        let forged = KemCiphertext::from_bytes(&bytes).unwrap();
        let a = kem::decapsulate(&sk, &forged).unwrap();
        let b = kem::decapsulate(&sk, &forged).unwrap();
        assert_eq!(a, b, "deterministic");
        assert_ne!(
            a, honest,
            "a low-order ct_X never reproduces the honest secret"
        );
        assert_ne!(a.as_bytes(), &[0u8; 32]);
    }
}

#[test]
fn xwing_low_order_pk_x_encapsulates() {
    let (_, pk) = kem::from_seed(&[0x24u8; 32]);
    let honest_pk_x = pk.as_bytes()[PUBLIC_KEY_LEN - 32..].to_vec();
    for p in low_order_points() {
        let mut bytes = *pk.as_bytes();
        bytes[PUBLIC_KEY_LEN - 32..].copy_from_slice(&p);
        assert_ne!(&bytes[PUBLIC_KEY_LEN - 32..], honest_pk_x.as_slice());
        let weak = HybridPublicKey::from_bytes(&bytes).unwrap();
        let mut rng = FixedRng::new(&[0x55u8; 64]);
        let (_, ss) = kem::encapsulate(&weak, &mut rng).unwrap();
        assert_ne!(ss.as_bytes(), &[0u8; 32]);
    }
}
