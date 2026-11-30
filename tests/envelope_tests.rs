//! L9-WP04 CPE-1 envelope tests (lane 3.1 wire format, `docs/FORMATS.md`).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::envelope::{self, Domain, FIXED_HEADER_LEN, MIN_LEN, PAYLOAD_NONCE_OFFSET};
use citrate_pqc::kem;
use citrate_pqc::PqcError;
use common::{read_golden, unhex, unhex_n, FailingRng};
use serde::Deserialize;

const GROUPS: Domain = Domain {
    magic: *b"CITRGRH\0",
    hkdf_info: b"citrate.test.groups-history.kek.v1",
};
const OTHER: Domain = Domain {
    magic: *b"CITROTH\0",
    hkdf_info: b"citrate.test.other.kek.v1",
};

fn keys(seed: u8) -> (kem::HybridSecretKey, kem::HybridPublicKey) {
    kem::from_seed(&[seed; 32])
}

#[test]
fn seal_open_roundtrip() {
    let (sk, pk) = keys(1);
    for len in [0usize, 1, 15, 16, 17, 1000, 70_000] {
        let pt: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        let blob = envelope::seal(&pk, &GROUPS, b"group/abc", &pt).unwrap();
        assert_eq!(blob.len(), MIN_LEN + len, "CPE-1 overhead is fixed");
        let out = envelope::open(&sk, &GROUPS, b"group/abc", &blob).unwrap();
        assert_eq!(out.as_slice(), pt.as_slice());
    }
}

#[test]
fn header_layout_is_the_frozen_wire_format() {
    let (_, pk) = keys(2);
    let blob = envelope::seal(&pk, &GROUPS, b"", b"x").unwrap();
    assert_eq!(&blob[0..4], b"CPE1");
    assert_eq!(blob[4..8], [0x01, 0x01, 0x01, 0x01], "ver, kem, aead, kdf");
    assert_eq!(&blob[8..16], b"CITRGRH\0");
    assert_eq!(FIXED_HEADER_LEN, 16);
    assert_eq!(PAYLOAD_NONCE_OFFSET, 16 + 1120 + 12 + 48);
    assert_eq!(MIN_LEN, PAYLOAD_NONCE_OFFSET + 12 + 16);
}

#[test]
fn two_seals_differ() {
    let (_, pk) = keys(3);
    let a = envelope::seal(&pk, &GROUPS, b"a", b"same").unwrap();
    let b = envelope::seal(&pk, &GROUPS, b"a", b"same").unwrap();
    assert_ne!(a, b, "fresh KEM ciphertext, DEK and nonces per object");
}

#[test]
fn aad_mismatch_fails() {
    let (sk, pk) = keys(4);
    let blob = envelope::seal(&pk, &GROUPS, b"group/abc", b"secret body").unwrap();
    for aad in [&b"group/xyz"[..], b"", b"group/abc\0", b"group/ab"] {
        assert_eq!(
            envelope::open(&sk, &GROUPS, aad, &blob).err(),
            Some(PqcError::Authentication)
        );
    }
}

#[test]
fn domain_mismatch_fails() {
    let (sk, pk) = keys(5);
    let blob = envelope::seal(&pk, &GROUPS, b"g", b"body").unwrap();
    assert_eq!(
        envelope::open(&sk, &OTHER, b"g", &blob).err(),
        Some(PqcError::Authentication)
    );
    // Same KDF label, different magic: the magic is checked and authenticated.
    let same_info = Domain {
        magic: *b"CITRXXX\0",
        hkdf_info: GROUPS.hkdf_info,
    };
    assert_eq!(
        envelope::open(&sk, &same_info, b"g", &blob).err(),
        Some(PqcError::Authentication)
    );
    // Same magic, different KDF label: the KEK differs, so the DEK unwrap fails.
    let same_magic = Domain {
        magic: GROUPS.magic,
        hkdf_info: b"citrate.test.other-label",
    };
    assert_eq!(
        envelope::open(&sk, &same_magic, b"g", &blob).err(),
        Some(PqcError::Authentication)
    );
}

#[test]
fn wrong_recipient_fails() {
    let (_, pk) = keys(6);
    let (other_sk, _) = keys(7);
    let blob = envelope::seal(&pk, &GROUPS, b"g", b"body").unwrap();
    assert_eq!(
        envelope::open(&other_sk, &GROUPS, b"g", &blob).err(),
        Some(PqcError::Authentication)
    );
}

#[test]
fn header_tamper_fails() {
    let (sk, pk) = keys(8);
    let blob = envelope::seal(&pk, &GROUPS, b"g", b"body").unwrap();
    // Every byte before the payload: header, KEM ciphertext, DEK nonce, wrapped
    // DEK and payload nonce. Each single-bit flip must fail without plaintext.
    for i in 0..(PAYLOAD_NONCE_OFFSET + 12) {
        for bit in [0x01u8, 0x80] {
            let mut t = blob.clone();
            t[i] ^= bit;
            assert!(
                envelope::open(&sk, &GROUPS, b"g", &t).is_err(),
                "flip byte {i} bit {bit:#x} must fail"
            );
        }
    }
}

#[test]
fn unknown_version_and_algorithms_are_named() {
    let (sk, pk) = keys(9);
    let blob = envelope::seal(&pk, &GROUPS, b"", b"v").unwrap();
    for (pos, byte) in [(4usize, 0x02u8), (5, 0x02), (6, 0x02), (7, 0x02)] {
        let mut t = blob.clone();
        t[pos] = byte;
        assert_eq!(
            envelope::open(&sk, &GROUPS, b"", &t).err(),
            Some(PqcError::UnsupportedVersion(byte)),
            "header byte {pos}"
        );
    }
    let mut t = blob.clone();
    t[0] = b'X';
    assert!(matches!(
        envelope::open(&sk, &GROUPS, b"", &t),
        Err(PqcError::UnsupportedVersion(_))
    ));
}

#[test]
fn truncation_fails() {
    let (sk, pk) = keys(10);
    let blob = envelope::seal(&pk, &GROUPS, b"g", b"a body of some length").unwrap();
    for len in 0..blob.len() {
        let r = envelope::open(&sk, &GROUPS, b"g", &blob[..len]);
        if len < MIN_LEN {
            assert_eq!(r.err(), Some(PqcError::InvalidLength), "len {len}");
        } else {
            assert_eq!(r.err(), Some(PqcError::Authentication), "len {len}");
        }
    }
    let mut longer = blob.clone();
    longer.push(0);
    assert_eq!(
        envelope::open(&sk, &GROUPS, b"g", &longer).err(),
        Some(PqcError::Authentication)
    );
}

#[test]
fn rewrap_keeps_payload_bytes() {
    let (sk1, pk1) = keys(11);
    let (sk2, pk2) = keys(12);
    let blob1 = envelope::seal(&pk1, &GROUPS, b"group/abc", b"history payload").unwrap();
    let blob2 = envelope::rewrap(&sk1, &pk2, &GROUPS, b"group/abc", &blob1).unwrap();
    assert_eq!(blob1.len(), blob2.len());
    assert_eq!(&blob1[..FIXED_HEADER_LEN], &blob2[..FIXED_HEADER_LEN]);
    assert_eq!(
        &blob1[PAYLOAD_NONCE_OFFSET..],
        &blob2[PAYLOAD_NONCE_OFFSET..],
        "payload nonce and ciphertext unchanged"
    );
    assert_ne!(
        &blob1[FIXED_HEADER_LEN..PAYLOAD_NONCE_OFFSET],
        &blob2[FIXED_HEADER_LEN..PAYLOAD_NONCE_OFFSET],
        "key wrap replaced"
    );
    assert_eq!(
        envelope::open(&sk2, &GROUPS, b"group/abc", &blob2)
            .unwrap()
            .as_slice(),
        b"history payload"
    );
    assert_eq!(
        envelope::open(&sk1, &GROUPS, b"group/abc", &blob2).err(),
        Some(PqcError::Authentication),
        "generation 1 no longer opens"
    );
}

#[test]
fn rewrap_refuses_tampered_payload_and_wrong_inputs() {
    let (sk1, pk1) = keys(13);
    let (sk2, pk2) = keys(14);
    let blob = envelope::seal(&pk1, &GROUPS, b"a", b"payload").unwrap();
    let mut t = blob.clone();
    let last = t.len() - 1;
    t[last] ^= 1;
    assert_eq!(
        envelope::rewrap(&sk1, &pk2, &GROUPS, b"a", &t).err(),
        Some(PqcError::Authentication),
        "rewrap authenticates the payload before re-sealing the key"
    );
    assert_eq!(
        envelope::rewrap(&sk2, &pk2, &GROUPS, b"a", &blob).err(),
        Some(PqcError::Authentication)
    );
    assert_eq!(
        envelope::rewrap(&sk1, &pk2, &OTHER, b"a", &blob).err(),
        Some(PqcError::Authentication)
    );
    assert_eq!(
        envelope::rewrap(&sk1, &pk2, &GROUPS, b"b", &blob).err(),
        Some(PqcError::Authentication)
    );
}

#[test]
fn empty_kdf_label_is_refused() {
    let (sk, pk) = keys(15);
    let bad = Domain {
        magic: *b"CITRBAD\0",
        hkdf_info: b"",
    };
    assert!(matches!(
        envelope::seal(&pk, &bad, b"", b"x"),
        Err(PqcError::Policy(_))
    ));
    let blob = envelope::seal(&pk, &GROUPS, b"", b"x").unwrap();
    assert!(matches!(
        envelope::open(&sk, &bad, b"", &blob),
        Err(PqcError::Policy(_))
    ));
}

#[test]
fn rng_failure_is_an_error() {
    let (_, pk) = keys(16);
    assert_eq!(
        citrate_pqc::hazmat::cpe1_seal_with_rng(&pk, &GROUPS, b"", b"x", &mut FailingRng).err(),
        Some(PqcError::Rng)
    );
}

#[derive(Deserialize)]
struct GoldenCpe1 {
    format: String,
    sk_seed: String,
    magic: String,
    hkdf_info: String,
    aad: String,
    plaintext: String,
    blob: String,
}

/// A blob written by the first CPE-1 implementation (this WP). It must open
/// with every later version of the crate: the format is frozen (lane 3.1).
#[test]
fn golden_cpe1_v1_opens() {
    let g: GoldenCpe1 = serde_json::from_str(&read_golden("cpe1-v1.json")).unwrap();
    assert_eq!(g.format, "CPE-1 v1");
    let (sk, _) = kem::from_seed(&unhex_n(&g.sk_seed));
    let info: &'static [u8] = Box::leak(unhex(&g.hkdf_info).into_boxed_slice());
    let d = Domain {
        magic: unhex_n(&g.magic),
        hkdf_info: info,
    };
    let blob = unhex(&g.blob);
    let pt = envelope::open(&sk, &d, &unhex(&g.aad), &blob).unwrap();
    assert_eq!(pt.as_slice(), unhex(&g.plaintext).as_slice());
}

/// Low-order and non-canonical X25519 points in ct_X (bytes 1104..1136): the X25519 half is
/// computed with no contributory check, so the object fails as `Authentication`. The
/// TypeScript twin pins the same result (`ts/test/interop.test.ts`), so the two never diverge.
#[test]
fn low_order_ct_x_is_authentication() {
    let g: GoldenCpe1 = serde_json::from_str(&read_golden("cpe1-v1.json")).unwrap();
    let (sk, _) = kem::from_seed(&unhex_n(&g.sk_seed));
    let info: &'static [u8] = Box::leak(unhex(&g.hkdf_info).into_boxed_slice());
    let d = Domain {
        magic: unhex_n(&g.magic),
        hkdf_info: info,
    };
    for p in [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ] {
        let mut b = unhex(&g.blob);
        b[16 + 1088..16 + 1120].copy_from_slice(&unhex(p));
        assert!(
            matches!(
                envelope::open(&sk, &d, &unhex(&g.aad), &b),
                Err(PqcError::Authentication)
            ),
            "{p}"
        );
    }
}
