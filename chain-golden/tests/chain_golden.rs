//! L9-WP05: chain storage crypto formats are frozen by vectors outside the chain.
//!
//! Golden files (`golden/chain/*.json`) were produced once by `citrate-storage`
//! at the federation manifest's chain pin (`generate_goldens`, ignored). From
//! then on every test only verifies:
//! - at-rest v2 values (the live RocksDB value format) open to the recorded
//!   plaintext with citrate-storage at the pin AND with an independent reader;
//! - QSSP v1 blobs open with an independent reader, and the serde form still
//!   parses as citrate-storage's `EncryptedData`. Kyber round-3 encapsulation is
//!   randomized and `HybridSecretKey` has no import API, so these vectors are
//!   decap-side: the recorded secret keys open the recorded blobs;
//! - live: citrate-storage at the pin still WRITES both formats (its output opens
//!   with the reference readers under the recorded keys).
//!
//! A chain pin bump that changes either format fails here before it ships.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_storage::crypto::at_rest::{AtRestCipher, EncryptionKey, AT_REST_VALUE_VERSION};
use citrate_storage::crypto::quantum_safe::{
    EncryptedData, HybridKEM, HybridPublicKey, QuantumSafeConfig, SecurityLevel,
};
use common::*;
use serde_json::{json, Value};

const AT_REST: &str = "at-rest-v2.json";
const QSSP: &str = "qssp-v1.json";

fn at_rest_cipher(g: &Value) -> AtRestCipher {
    AtRestCipher::new(&EncryptionKey::from_bytes(unhex_n::<32>(&g["master_key"])))
}

fn qssp_public(g: &Value) -> HybridPublicKey {
    HybridPublicKey {
        pq_public: unhex(&g["keys"]["kyber768_pk"]),
        classical_public: unhex(&g["keys"]["x25519_pk"]),
        security_level: SecurityLevel::High,
    }
}

fn qssp_open(g: &Value, encrypted: &Value, aad: &[u8]) -> Result<Vec<u8>, &'static str> {
    qssp_v1_decrypt(
        &unhex(&g["keys"]["kyber768_sk"]),
        &unhex_n::<32>(&g["keys"]["x25519_sk"]),
        u8::try_from(g["security_level"].as_u64().unwrap()).unwrap(),
        encrypted,
        aad,
    )
}

#[test]
fn goldens_come_from_the_manifest_chain_pin() {
    for name in [AT_REST, QSSP] {
        assert_eq!(
            read_golden(name)["source"]["rev"].as_str(),
            Some(CHAIN_REV),
            "{name}"
        );
    }
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    assert!(
        manifest.contains(&format!("rev = \"{CHAIN_REV}\"")),
        "Cargo.toml pins citrate-storage at CHAIN_REV"
    );
}

#[test]
fn at_rest_v2_values_open_with_storage_crate() {
    let g = read_golden(AT_REST);
    assert_eq!(AT_REST_VALUE_VERSION, 2);
    let c = at_rest_cipher(&g);
    assert_eq!(c.key_commitment(), unhex_n::<32>(&g["key_commitment"]));
    let cases = g["cases"].as_array().unwrap();
    assert!(cases.len() >= 5);
    for case in cases {
        let cf = case["cf"].as_str().unwrap();
        let sealed = unhex(&case["sealed"]);
        assert!(AtRestCipher::looks_sealed(&sealed), "{cf}");
        let pt = c
            .open_value(cf, &unhex(&case["record_key"]), &sealed)
            .unwrap();
        assert_eq!(pt, unhex(&case["plaintext"]), "{cf}");
    }
}

#[test]
fn at_rest_v2_values_open_with_reference_reader() {
    let g = read_golden(AT_REST);
    let master = unhex_n::<32>(&g["master_key"]);
    assert_eq!(
        at_rest_v2_commitment(&master),
        unhex_n::<32>(&g["key_commitment"])
    );
    for case in g["cases"].as_array().unwrap() {
        let cf = case["cf"].as_str().unwrap();
        let pt = at_rest_v2_open(
            &master,
            cf,
            &unhex(&case["record_key"]),
            &unhex(&case["sealed"]),
        )
        .unwrap();
        assert_eq!(pt, unhex(&case["plaintext"]), "{cf}");
    }
}

#[test]
fn at_rest_v2_value_is_bound_to_its_location() {
    let g = read_golden(AT_REST);
    let c = at_rest_cipher(&g);
    let case = &g["cases"][0];
    let cf = case["cf"].as_str().unwrap();
    let rk = unhex(&case["record_key"]);
    let sealed = unhex(&case["sealed"]);
    let mut other_rk = rk.clone();
    other_rk.push(0);
    assert!(
        c.open_value(cf, &other_rk, &sealed).is_err(),
        "other record key"
    );
    let other_cf = if cf == "state" { "blocks" } else { "state" };
    assert!(
        c.open_value(other_cf, &rk, &sealed).is_err(),
        "other column family"
    );
    let mut flipped = sealed.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(c.open_value(cf, &rk, &flipped).is_err(), "tag");
    assert!(at_rest_v2_open(&unhex_n::<32>(&g["master_key"]), cf, &rk, &flipped).is_err());
}

#[test]
fn at_rest_v2_storage_crate_still_writes_the_format() {
    let g = read_golden(AT_REST);
    let c = at_rest_cipher(&g);
    let master = unhex_n::<32>(&g["master_key"]);
    for case in g["cases"].as_array().unwrap() {
        let cf = case["cf"].as_str().unwrap();
        let rk = unhex(&case["record_key"]);
        let pt = unhex(&case["plaintext"]);
        let sealed = c.seal(cf, &rk, &pt).unwrap();
        assert_eq!(
            &sealed[..6],
            &unhex(&case["sealed"])[..6],
            "{cf}: same prefix"
        );
        assert_eq!(
            sealed.len(),
            unhex(&case["sealed"]).len(),
            "{cf}: same length"
        );
        assert_eq!(
            at_rest_v2_open(&master, cf, &rk, &sealed).unwrap(),
            pt,
            "{cf}"
        );
    }
}

#[test]
fn qssp_v1_blobs_open_with_reference_reader() {
    let g = read_golden(QSSP);
    let cases = g["cases"].as_array().unwrap();
    assert!(cases.len() >= 3);
    for case in cases {
        let pt = qssp_open(&g, &case["encrypted"], &unhex(&case["aad"])).unwrap();
        assert_eq!(pt, unhex(&case["plaintext"]));
    }
}

#[test]
fn qssp_v1_blobs_parse_as_storage_encrypted_data() {
    let g = read_golden(QSSP);
    for case in g["cases"].as_array().unwrap() {
        let parsed: EncryptedData = serde_json::from_value(case["encrypted"].clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&parsed).unwrap(),
            case["encrypted"],
            "serde shape unchanged"
        );
    }
}

#[test]
fn qssp_v1_tampered_blob_refused_by_reference_reader() {
    let g = read_golden(QSSP);
    let case = &g["cases"][0];
    let aad = unhex(&case["aad"]);
    let mut e = case["encrypted"].clone();
    let b = e["ciphertext"][0].as_u64().unwrap();
    e["ciphertext"][0] = json!(b ^ 1);
    assert_eq!(qssp_open(&g, &e, &aad), Err("authentication"));
    let mut wrong_aad = aad.clone();
    wrong_aad.push(1);
    assert_eq!(
        qssp_open(&g, &case["encrypted"], &wrong_aad),
        Err("aad hash")
    );
}

#[test]
fn qssp_v1_storage_crate_still_writes_the_format() {
    let g = read_golden(QSSP);
    let kem = HybridKEM::new(QuantumSafeConfig::default());
    let pk = qssp_public(&g);
    for case in g["cases"].as_array().unwrap() {
        let pt = unhex(&case["plaintext"]);
        let aad = unhex(&case["aad"]);
        let fresh = serde_json::to_value(kem.encrypt(&pk, &pt, &aad).unwrap()).unwrap();
        assert_eq!(qssp_open(&g, &fresh, &aad).unwrap(), pt);
    }
}

/// One-shot generator. Run once at a pin with
/// `cargo test --test chain_golden -- --ignored generate_goldens`; it refuses to
/// overwrite a committed golden (delete the file deliberately to regenerate).
#[test]
#[ignore = "one-shot golden generator for L9-WP05; the committed goldens are only verified"]
fn generate_goldens() {
    use pqcrypto_kyber::kyber768;
    use pqcrypto_traits::kem::{PublicKey as _, SecretKey as _};
    use rand::RngCore;

    let source = json!({
        "repo": "CitrateNetwork/citrate-chain",
        "rev": CHAIN_REV,
        "crate": "citrate-storage",
        "files": ["core/storage/src/crypto/at_rest.rs", "core/storage/src/crypto/quantum_safe.rs"],
    });

    let at_rest = golden_path(AT_REST);
    if !at_rest.exists() {
        // A fixed, public test key: these values protect nothing.
        let master: [u8; 32] =
            blake3::derive_key("citrate-pqc/chain-golden/at-rest-v2 test key", b"L9-WP05");
        let c = AtRestCipher::new(&EncryptionKey::from_bytes(master));
        let inputs: [(&str, &[u8], &[u8]); 6] = [
            ("blocks", &[0x11; 32], b"block body bytes"),
            ("state", b"\x00account\x01", &[0xab; 300]),
            ("metadata", b"", b"empty record key"),
            ("dag_tips", b"tip", b""),
            ("default", b"k", b"v"),
            (
                "future_cf_not_in_the_list",
                b"later",
                b"a column family added after construction",
            ),
        ];
        let cases: Vec<Value> = inputs
            .iter()
            .map(|(cf, rk, pt)| {
                json!({
                    "cf": cf,
                    "record_key": hex::encode(rk),
                    "plaintext": hex::encode(pt),
                    "sealed": hex::encode(c.seal(cf, rk, pt).unwrap()),
                })
            })
            .collect();
        let doc = json!({
            "format": "citrate-storage at-rest value v2: \"QSSP\" | 0x02 | 0x01 (AES-256-GCM) | nonce (12) | ct+tag; per-CF key BLAKE3 derive_key(\"citrate-storage/at-rest/v1/cf/\" + cf, master); AAD = cf || 0x00 || record key",
            "source": source,
            "master_key": hex::encode(master),
            "key_commitment": hex::encode(c.key_commitment()),
            "cases": cases,
        });
        std::fs::write(&at_rest, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    }

    let qssp = golden_path(QSSP);
    if !qssp.exists() {
        let (kpk, ksk) = kyber768::keypair();
        let xsk = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
        let xpk = x25519_dalek::PublicKey::from(&xsk);
        let pk = HybridPublicKey {
            pq_public: kpk.as_bytes().to_vec(),
            classical_public: xpk.as_bytes().to_vec(),
            security_level: SecurityLevel::High,
        };
        let kem = HybridKEM::new(QuantumSafeConfig::default());
        let mut big = vec![0u8; 1024];
        rand::rngs::OsRng.fill_bytes(&mut big);
        let inputs: [(&[u8], &[u8]); 4] = [
            (b"model weights shard 0", b"citrate:model:0"),
            (b"", b"empty plaintext"),
            (b"no aad", b""),
            (&big, b"1 KiB random"),
        ];
        let cases: Vec<Value> = inputs
            .iter()
            .map(|(pt, aad)| {
                json!({
                    "aad": hex::encode(aad),
                    "plaintext": hex::encode(pt),
                    "encrypted": serde_json::to_value(kem.encrypt(&pk, pt, aad).unwrap()).unwrap(),
                })
            })
            .collect();
        let doc = json!({
            "format": "citrate-storage QSSP v1 HybridKEM::encrypt (Kyber-768 round 3 + X25519, SHA3-512 combiner, AES-256-GCM); `encrypted` is the serde_json form of EncryptedData. Decap-side vectors: encapsulation is randomized.",
            "source": source,
            "security_level": SecurityLevel::High as u8,
            "keys": {
                "note": "test keys generated for this file; they protect nothing",
                "kyber768_pk": hex::encode(kpk.as_bytes()),
                "kyber768_sk": hex::encode(ksk.as_bytes()),
                "x25519_pk": hex::encode(xpk.as_bytes()),
                "x25519_sk": hex::encode(xsk.to_bytes()),
            },
            "cases": cases,
        });
        std::fs::write(&qssp, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    }
}
