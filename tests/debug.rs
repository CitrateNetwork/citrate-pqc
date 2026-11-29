//! `Debug` of a secret type never prints its bytes.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::kem;

fn leaks(dbg: &str, secret: &[u8]) -> bool {
    let lower = hex::encode(secret);
    let upper = lower.to_uppercase();
    let list = format!("{secret:?}");
    // Any 4-byte window of the secret, hex or decimal list form.
    let window_hex = lower.get(0..8).unwrap_or_default().to_string();
    dbg.contains(&lower)
        || dbg.contains(&upper)
        || dbg.contains(&list)
        || dbg.contains(&window_hex)
        || dbg.contains(&format!("{}, {}, {}", secret[0], secret[1], secret[2]))
}

#[test]
fn secret_types_debug_redacts() {
    let seed = [0x3Cu8, 0x99, 0x10, 0xFE, 0x42, 0x07, 0xAB, 0xCD]
        .iter()
        .cycle()
        .take(32)
        .copied()
        .collect::<Vec<u8>>();
    let seed: [u8; 32] = seed.try_into().unwrap();
    let (sk, pk) = kem::from_seed(&seed);
    let (_, ss) = citrate_pqc::hazmat::xwing_encapsulate_derand(&pk, &[0x61u8; 64]).unwrap();

    for dbg in [format!("{sk:?}"), format!("{sk:#?}")] {
        assert!(dbg.contains("redacted"), "{dbg}");
        assert!(!leaks(&dbg, sk.as_seed_bytes()), "{dbg}");
    }
    for dbg in [format!("{ss:?}"), format!("{ss:#?}")] {
        assert!(dbg.contains("redacted"), "{dbg}");
        assert!(!leaks(&dbg, ss.as_bytes()), "{dbg}");
    }
    // Public values may print, but stay short (a fingerprint, not 1216 bytes).
    assert!(format!("{pk:?}").len() < 120);
}
