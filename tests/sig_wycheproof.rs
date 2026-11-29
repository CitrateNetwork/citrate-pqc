//! Wycheproof Ed25519 vectors (C2SP/wycheproof `testvectors_v1/ed25519_test.json`,
//! verbatim, SHA-256 in `vectors/SOURCES.md`) against the strict verifier the
//! dual policy uses. "acceptable" cases may go either way under Wycheproof's
//! rules; they must not panic and are counted.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::hazmat;
use common::{read_vector, unhex};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File {
    algorithm: String,
    test_groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    public_key: Key,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
struct Key {
    pk: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    tc_id: u32,
    msg: String,
    sig: String,
    result: String,
}

#[test]
fn ed25519_vectors() {
    let f: File = serde_json::from_str(&read_vector("wycheproof/ed25519_test.json")).unwrap();
    assert_eq!(f.algorithm, "EDDSA");
    let mut counts = [0usize; 3];
    for g in &f.test_groups {
        let pk = unhex(&g.public_key.pk);
        for t in &g.tests {
            let ok = hazmat::ed25519_verify_strict(&pk, &unhex(&t.msg), &unhex(&t.sig));
            match t.result.as_str() {
                "valid" => {
                    assert!(ok, "tc {} must verify", t.tc_id);
                    counts[0] += 1;
                }
                "invalid" => {
                    assert!(!ok, "tc {} must not verify", t.tc_id);
                    counts[1] += 1;
                }
                "acceptable" => {
                    let _ = ok;
                    counts[2] += 1;
                }
                other => panic!("tc {}: unexpected result {other}", t.tc_id),
            }
        }
    }
    assert_eq!(counts, [117, 64, 29], "every case ran");
}
