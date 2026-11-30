//! One-shot writer for `golden/sig-dual-v1.json` (L9-WP19 part 2).
//!
//! Ignored by default, like `golden_gen.rs`: the file was written once by this
//! generator and is never regenerated, only verified
//! (`sig_golden::golden_dual_v1_verifies`). It freezes the dual-signature
//! format (the Ed25519 message prefix, the PQ context string, the algorithm
//! codes) for both PQ algorithms. It is a format fixture: the ML-DSA-65 and
//! SLH-DSA-SHA2-128s known-answer tests come from upstream files under
//! `vectors/` (`sig_kat.rs`, `sig_wycheproof.rs`). Run only with
//! `CITRATE_PQC_WRITE_GOLDEN=1 cargo test --all-features --test golden_gen_sig -- --ignored`.
#![cfg(feature = "sign")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::sig::{self, PqSigAlg, PqSigningKey, DUAL_CONTEXT};
use rand_core::{OsRng, RngCore};

#[test]
#[ignore = "writes the frozen golden file; run once by hand"]
fn write_sig_golden_file() {
    assert_eq!(
        std::env::var("CITRATE_PQC_WRITE_GOLDEN").as_deref(),
        Ok("1"),
        "refusing to overwrite goldens without CITRATE_PQC_WRITE_GOLDEN=1"
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("golden/sig-dual-v1.json");
    assert!(
        !path.exists(),
        "golden/sig-dual-v1.json is frozen; never regenerate it"
    );

    let msg = b"dual-signature v1 golden message: frozen 2026-11-30 (L9-WP19)";
    let mut ed_seed = [0u8; 32];
    OsRng.fill_bytes(&mut ed_seed);
    let ed_pk = sig::ed25519_public_key(&ed_seed);
    let mut cases = Vec::new();
    for alg in [PqSigAlg::MlDsa65, PqSigAlg::SlhDsaSha2_128s] {
        let (pq, pq_pk) = PqSigningKey::generate(alg, &mut OsRng).unwrap();
        let d = sig::sign_dual(&ed_seed, &pq, msg, &mut OsRng).unwrap();
        cases.push(serde_json::json!({
            "pq_alg": alg as u8,
            "pq_pk": hex::encode(&pq_pk),
            "classical_ed25519": hex::encode(d.classical_ed25519),
            "pq": hex::encode(&d.pq),
        }));
    }
    let v = serde_json::json!({
        "format": "citrate-pqc dual signature v1",
        "note": "format fixture written once by tests/golden_gen_sig.rs; never regenerate",
        "context": hex::encode(DUAL_CONTEXT),
        "msg": hex::encode(msg),
        "ed25519_pk": hex::encode(ed_pk),
        "cases": cases,
    });
    let mut s = serde_json::to_string_pretty(&v).unwrap();
    s.push('\n');
    std::fs::write(&path, s).unwrap();
}
