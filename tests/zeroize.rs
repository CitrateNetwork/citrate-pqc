//! Secret-bearing types are wiped on drop (`ZeroizeOnDrop`) and on demand.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::kem::{self, HybridSecretKey, SharedSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
fn assert_zeroize<T: Zeroize>() {}

#[test]
fn secret_types_zeroize_on_drop() {
    // Compile-time: the drop glue of each secret type wipes its bytes.
    assert_zeroize_on_drop::<HybridSecretKey>();
    assert_zeroize_on_drop::<SharedSecret>();
    assert_zeroize::<SharedSecret>();

    // Run-time: the wipe the drop glue calls really clears the bytes.
    // HybridSecretKey has no public zeroize() (a wiped key would still work);
    // its seed is wiped by its Drop impl. The ML-KEM key wipe has a unit test
    // in src/kem.rs.
    let (_sk, pk) = kem::from_seed(&[0xA5u8; 32]);

    let (_, mut ss) = citrate_pqc::hazmat::xwing_encapsulate_derand(&pk, &[0x5Au8; 64]).unwrap();
    assert_ne!(ss.as_bytes(), &[0u8; 32]);
    ss.zeroize();
    assert_eq!(ss.as_bytes(), &[0u8; 32]);

    // Component secrets come back in `Zeroizing` wrappers.
    let (ek, dk) = citrate_pqc::hazmat::mlkem768::keygen_internal(&[1u8; 32], &[2u8; 32]);
    let mut dk = dk;
    let (c, mut k) = citrate_pqc::hazmat::mlkem768::encaps_internal(&ek, &[3u8; 32]).unwrap();
    let mut k2 = citrate_pqc::hazmat::mlkem768::decaps(dk.as_slice(), &c).unwrap();
    let mut x = citrate_pqc::hazmat::x25519(&[7u8; 32], &[9u8; 32]);
    dk.zeroize();
    k.zeroize();
    k2.zeroize();
    x.zeroize();
    assert!(dk.iter().all(|b| *b == 0));
    assert_eq!(*k, [0u8; 32]);
    assert_eq!(*k2, [0u8; 32]);
    assert_eq!(*x, [0u8; 32]);
}
