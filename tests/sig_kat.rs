//! L9-WP06 known-answer tests for the PQ signature backends (verify only).
//!
//! Data sources (Rule 7), upstream commit and SHA-256 in `vectors/SOURCES.md`:
//! - NIST ACVP-Server `ML-DSA-sigVer-FIPS204` and `SLH-DSA-sigVer-FIPS205`
//!   internal projections, the ML-DSA-65 and SLH-DSA-SHA2-128s groups with the
//!   external interface and pure (no pre-hash) signing, the mode this crate uses.
//! - Wycheproof `mldsa_65_verify_test.json` (verbatim).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::hazmat;
use common::{read_vector, unhex};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Acvp {
    test_groups: Vec<AcvpGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcvpGroup {
    parameter_set: String,
    signature_interface: String,
    pre_hash: String,
    tests: Vec<AcvpCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcvpCase {
    tc_id: u32,
    test_passed: bool,
    pk: String,
    message: String,
    context: String,
    signature: String,
}

fn acvp(file: &str, set: &str) -> Vec<AcvpCase> {
    let f: Acvp = serde_json::from_str(&read_vector(file)).unwrap();
    let mut out = Vec::new();
    for g in f.test_groups {
        assert_eq!(g.parameter_set, set);
        assert_eq!(
            (g.signature_interface.as_str(), g.pre_hash.as_str()),
            ("external", "pure")
        );
        out.extend(g.tests);
    }
    out
}

#[test]
fn mldsa65_acvp_verify() {
    let cases = acvp("acvp/sigVer-ML-DSA-65.json", "ML-DSA-65");
    let mut passed = 0;
    for t in &cases {
        let ok = hazmat::mldsa65_verify(
            &unhex(&t.pk),
            &unhex(&t.message),
            &unhex(&t.context),
            &unhex(&t.signature),
        );
        assert_eq!(ok, t.test_passed, "tc {}", t.tc_id);
        passed += usize::from(ok);
    }
    assert_eq!(
        (cases.len(), passed),
        (15, 3),
        "every ML-DSA-65 external/pure case ran"
    );
}

#[test]
fn slhdsa_sha2_128s_acvp_verify() {
    let cases = acvp("acvp/sigVer-SLH-DSA-SHA2-128s.json", "SLH-DSA-SHA2-128s");
    let mut passed = 0;
    for t in &cases {
        let ok = hazmat::slhdsa_sha2_128s_verify(
            &unhex(&t.pk),
            &unhex(&t.message),
            &unhex(&t.context),
            &unhex(&t.signature),
        );
        assert_eq!(ok, t.test_passed, "tc {}", t.tc_id);
        passed += usize::from(ok);
    }
    assert_eq!(
        (cases.len(), passed),
        (14, 2),
        "every SLH-DSA-SHA2-128s external/pure case ran"
    );
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Wyche {
    test_groups: Vec<WycheGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WycheGroup {
    public_key: String,
    tests: Vec<WycheCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WycheCase {
    tc_id: u32,
    msg: String,
    sig: String,
    #[serde(default)]
    ctx: Option<String>,
    result: String,
}

#[test]
fn mldsa65_wycheproof_verify() {
    let f: Wyche =
        serde_json::from_str(&read_vector("wycheproof/mldsa_65_verify_test.json")).unwrap();
    let (mut valid, mut invalid) = (0usize, 0usize);
    for g in &f.test_groups {
        let pk = unhex(&g.public_key);
        for t in &g.tests {
            let ctx = t.ctx.as_deref().map(unhex).unwrap_or_default();
            let ok = hazmat::mldsa65_verify(&pk, &unhex(&t.msg), &ctx, &unhex(&t.sig));
            match t.result.as_str() {
                "valid" => {
                    assert!(ok, "tc {} must verify", t.tc_id);
                    valid += 1;
                }
                "invalid" => {
                    assert!(!ok, "tc {} must not verify", t.tc_id);
                    invalid += 1;
                }
                other => panic!("tc {}: unexpected result {other}", t.tc_id),
            }
        }
    }
    assert_eq!((valid, invalid), (79, 131), "every case ran");
}
