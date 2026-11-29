//! One-shot writer for the committed golden blobs under `golden/`.
//!
//! Ignored by default. The goldens freeze the CPE-1 and CPS-1 formats: they
//! were written once by this generator (with OS randomness) when the formats
//! were introduced (L9-WP04) and are never regenerated, only opened
//! (`envelope_tests::golden_cpe1_v1_opens`, `sym_tests::golden_cps1_v1_opens`).
//! They are format fixtures, not known-answer vectors for a standard
//! algorithm: the AES-GCM, HKDF and X-Wing KATs come from upstream files under
//! `vectors/`. Run only with
//! `CITRATE_PQC_WRITE_GOLDEN=1 cargo test --test golden_gen -- --ignored`.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::envelope::{self, Domain};
use citrate_pqc::kem;
use citrate_pqc::sym::{self, SymKey};
use rand_core::{OsRng, RngCore};

const D: Domain = Domain {
    magic: *b"CITRGLD\0",
    hkdf_info: b"citrate-pqc.golden.cpe1.kek.v1",
};

#[test]
#[ignore = "writes the frozen golden files; run once by hand"]
fn write_golden_files() {
    assert_eq!(
        std::env::var("CITRATE_PQC_WRITE_GOLDEN").as_deref(),
        Ok("1"),
        "refusing to overwrite goldens without CITRATE_PQC_WRITE_GOLDEN=1"
    );
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("golden");
    std::fs::create_dir_all(&dir).unwrap();

    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let (_, pk) = kem::from_seed(&seed);
    let aad = b"golden/cpe1/aad";
    let pt = b"CPE-1 v1 golden plaintext: frozen 2026-11-29 (L9-WP04)";
    let blob = envelope::seal(&pk, &D, aad, pt).unwrap();
    let cpe1 = serde_json::json!({
        "format": "CPE-1 v1",
        "note": "format fixture written once by tests/golden_gen.rs; never regenerate",
        "sk_seed": hex::encode(seed),
        "magic": hex::encode(D.magic),
        "hkdf_info": hex::encode(D.hkdf_info),
        "aad": hex::encode(aad),
        "plaintext": hex::encode(pt),
        "blob": hex::encode(&blob),
    });
    write(&dir.join("cpe1-v1.json"), &cpe1);

    let mut k = [0u8; 32];
    OsRng.fill_bytes(&mut k);
    let key = SymKey::from_bytes(&k).unwrap();
    let aad = b"golden/cps1/aad";
    let pt = b"CPS-1 v1 golden plaintext: frozen 2026-11-29 (L9-WP04)";
    let v = sym::seal_value(&key, aad, pt).unwrap();
    let cps1 = serde_json::json!({
        "format": "CPS-1 v1",
        "note": "format fixture written once by tests/golden_gen.rs; never regenerate",
        "key": hex::encode(k),
        "aad": hex::encode(aad),
        "plaintext": hex::encode(pt),
        "blob": hex::encode(&v),
    });
    write(&dir.join("cps1-v1.json"), &cps1);
}

fn write(path: &std::path::Path, v: &serde_json::Value) {
    let mut s = serde_json::to_string_pretty(v).unwrap();
    s.push('\n');
    std::fs::write(path, s).unwrap();
}
