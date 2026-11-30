//! L9-WP04 CPS-1 symmetric value format tests (lane 3.1, `docs/FORMATS.md`).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use std::collections::HashSet;

use citrate_pqc::sym::{self, SymKey, CPS1_MIN_LEN, CPS1_SALT_LEN};
use citrate_pqc::PqcError;
use common::{read_golden, unhex, FailingRng};
use serde::Deserialize;

fn key(b: u8) -> SymKey {
    SymKey::from_bytes(&[b; 32]).unwrap()
}

#[test]
fn cps1_roundtrip() {
    let k = key(1);
    for len in [0usize, 1, 31, 32, 33, 4096] {
        let pt: Vec<u8> = (0..len).map(|i| (i * 13 + 1) as u8).collect();
        let ct = sym::seal_value(&k, b"cf/record-key", &pt).unwrap();
        assert_eq!(ct.len(), CPS1_MIN_LEN + len);
        assert_eq!(&ct[0..5], b"CPS1\x01");
        let out = sym::open_value(&k, b"cf/record-key", &ct).unwrap();
        assert_eq!(out.as_slice(), pt.as_slice());
    }
}

#[test]
fn cps1_wrong_key_aad_or_tamper_fails() {
    let k = key(2);
    let ct = sym::seal_value(&k, b"a", b"value").unwrap();
    assert_eq!(
        sym::open_value(&key(3), b"a", &ct).err(),
        Some(PqcError::Authentication)
    );
    assert_eq!(
        sym::open_value(&k, b"b", &ct).err(),
        Some(PqcError::Authentication)
    );
    // The aad length is encoded, so moving a byte between aad and nothing fails.
    assert_eq!(
        sym::open_value(&k, b"a\0", &ct).err(),
        Some(PqcError::Authentication)
    );
    for i in 0..ct.len() {
        let mut t = ct.clone();
        t[i] ^= 0x01;
        assert!(sym::open_value(&k, b"a", &t).is_err(), "flip byte {i}");
    }
    for len in 0..ct.len() {
        let r = sym::open_value(&k, b"a", &ct[..len]);
        if len < CPS1_MIN_LEN {
            assert_eq!(r.err(), Some(PqcError::InvalidLength), "len {len}");
        } else {
            assert!(r.is_err(), "len {len}");
        }
    }
    let mut t = ct.clone();
    t[4] = 0x02;
    assert_eq!(
        sym::open_value(&k, b"a", &t).err(),
        Some(PqcError::UnsupportedVersion(0x02))
    );
}

/// A long-lived key with a high write volume: every value gets its own 256-bit
/// salt (so its own AES key), which is what removes the GCM nonce-reuse risk.
#[test]
fn cps1_salt_uniqueness_10k() {
    let k = key(4);
    let mut salts = HashSet::new();
    for i in 0..10_000u32 {
        let ct = sym::seal_value(&k, b"", &i.to_le_bytes()).unwrap();
        assert!(
            salts.insert(ct[5..5 + CPS1_SALT_LEN].to_vec()),
            "salt repeated"
        );
    }
}

#[test]
fn symkey_rejects_wrong_lengths_and_redacts_debug() {
    for len in (0..64).filter(|l| *l != 32) {
        assert_eq!(
            SymKey::from_bytes(&vec![1u8; len]).err(),
            Some(PqcError::InvalidLength)
        );
    }
    let k = key(0xab);
    let dbg = format!("{k:?}");
    assert!(!dbg.to_lowercase().contains("abab"), "{dbg}");
    assert!(!dbg.contains("171"), "{dbg}");
}

#[test]
fn cps1_rng_failure_is_an_error() {
    assert_eq!(
        citrate_pqc::hazmat::cps1_seal_with_rng(&key(5), b"", b"x", &mut FailingRng).err(),
        Some(PqcError::Rng)
    );
    assert!(matches!(
        SymKey::generate(&mut FailingRng),
        Err(PqcError::Rng)
    ));
}

#[derive(Deserialize)]
struct GoldenCps1 {
    format: String,
    key: String,
    aad: String,
    plaintext: String,
    blob: String,
}

#[test]
fn golden_cps1_v1_opens() {
    let g: GoldenCps1 = serde_json::from_str(&read_golden("cps1-v1.json")).unwrap();
    assert_eq!(g.format, "CPS-1 v1");
    let k = SymKey::from_bytes(&unhex(&g.key)).unwrap();
    let pt = sym::open_value(&k, &unhex(&g.aad), &unhex(&g.blob)).unwrap();
    assert_eq!(pt.as_slice(), unhex(&g.plaintext).as_slice());
}

/// L9-WP19 part 3 (first mutation run): `as_bytes` must return the key the value was built
/// from. Without this, a mutant returning a constant key survived: nothing read the bytes back.
#[test]
fn as_bytes_returns_the_key_it_was_built_from() {
    let raw: [u8; 32] = core::array::from_fn(|i| (i as u8) ^ 0x5a);
    let k = SymKey::from_bytes(&raw).unwrap();
    assert_eq!(k.as_bytes(), &raw);
    // A key stored with as_bytes and loaded with from_bytes opens what the original sealed.
    let reloaded = SymKey::from_bytes(k.as_bytes()).unwrap();
    let ct = sym::seal_value(&k, b"cps1 aad", b"value").unwrap();
    assert_eq!(
        sym::open_value(&reloaded, b"cps1 aad", &ct)
            .unwrap()
            .as_slice(),
        b"value"
    );
}
