//! Wycheproof AES-GCM vectors (C2SP/wycheproof `testvectors_v1/aes_gcm_test.json`,
//! source and SHA-256 in `vectors/SOURCES.md`) against the AES-256-GCM backend
//! that CPE-1 and CPS-1 use. Only the parameters the formats use are in scope:
//! 256-bit keys, 96-bit nonces, 128-bit tags.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::hazmat;
use common::{read_vector, unhex, unhex_n};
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
    key_size: u32,
    iv_size: u32,
    tag_size: u32,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    tc_id: u32,
    key: String,
    iv: String,
    aad: String,
    msg: String,
    ct: String,
    tag: String,
    result: String,
}

#[test]
fn aes256gcm_wycheproof() {
    let f: File = serde_json::from_str(&read_vector("wycheproof/aes_gcm_test.json")).unwrap();
    assert_eq!(f.algorithm, "AES-GCM");
    let (mut valid, mut invalid) = (0usize, 0usize);
    for g in &f.test_groups {
        if (g.key_size, g.iv_size, g.tag_size) != (256, 96, 128) {
            continue;
        }
        for t in &g.tests {
            let key: [u8; 32] = unhex_n(&t.key);
            let nonce: [u8; 12] = unhex_n(&t.iv);
            let aad = unhex(&t.aad);
            let mut sealed = unhex(&t.ct);
            sealed.extend_from_slice(&unhex(&t.tag));
            let opened = hazmat::aes256gcm_open(&key, &nonce, &aad, &sealed);
            match t.result.as_str() {
                "valid" => {
                    let msg = unhex(&t.msg);
                    assert_eq!(
                        hazmat::aes256gcm_seal(&key, &nonce, &aad, &msg).unwrap(),
                        sealed,
                        "seal tc {}",
                        t.tc_id
                    );
                    assert_eq!(
                        opened.unwrap().as_slice(),
                        msg.as_slice(),
                        "open tc {}",
                        t.tc_id
                    );
                    valid += 1;
                }
                "invalid" => {
                    assert!(opened.is_err(), "tc {} must not open", t.tc_id);
                    invalid += 1;
                }
                other => panic!("tc {}: unexpected result {other}", t.tc_id),
            }
        }
    }
    assert_eq!((valid, invalid), (39, 27), "every in-scope case ran");
}
