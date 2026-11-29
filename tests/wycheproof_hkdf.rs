//! Wycheproof HKDF-SHA-256 vectors (C2SP/wycheproof
//! `testvectors_v1/hkdf_sha256_test.json`, source and SHA-256 in
//! `vectors/SOURCES.md`). The file includes the RFC 5869 SHA-256 test cases
//! (tcId 1-3, comment "RFC 5869"), so RFC 5869 is covered from the same source.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::{hazmat, PqcError};
use common::{read_vector, unhex};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File {
    algorithm: String,
    test_groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    tests: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    tc_id: u32,
    comment: String,
    ikm: String,
    salt: String,
    info: String,
    size: usize,
    okm: String,
    result: String,
}

#[test]
fn hkdf_sha256_wycheproof() {
    let f: File = serde_json::from_str(&read_vector("wycheproof/hkdf_sha256_test.json")).unwrap();
    assert_eq!(f.algorithm, "HKDF-SHA-256");
    let (mut valid, mut invalid, mut rfc) = (0usize, 0usize, 0usize);
    for g in &f.test_groups {
        for t in &g.tests {
            let out = hazmat::hkdf_sha256(&unhex(&t.salt), &unhex(&t.ikm), &unhex(&t.info), t.size);
            match t.result.as_str() {
                "valid" => {
                    assert_eq!(
                        out.unwrap().as_slice(),
                        unhex(&t.okm).as_slice(),
                        "tc {}",
                        t.tc_id
                    );
                    valid += 1;
                    if t.comment == "RFC 5869" {
                        rfc += 1;
                    }
                }
                "invalid" => {
                    assert_eq!(out.err(), Some(PqcError::InvalidLength), "tc {}", t.tc_id);
                    invalid += 1;
                }
                other => panic!("tc {}: unexpected result {other}", t.tc_id),
            }
        }
    }
    assert_eq!((valid, invalid, rfc), (83, 3, 3), "every case ran");
}
