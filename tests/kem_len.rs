//! Every byte-string input accepts exactly one length; every other length is
//! `PqcError::InvalidLength`, never a panic or a truncation.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::hazmat::mlkem768;
use citrate_pqc::kem::{
    self, HybridPublicKey, HybridSecretKey, KemAlg, KemCiphertext, CIPHERTEXT_LEN, PUBLIC_KEY_LEN,
    SECRET_KEY_LEN, SHARED_SECRET_LEN,
};
use citrate_pqc::PqcError;

#[test]
fn rejects_wrong_lengths() {
    assert_eq!(PUBLIC_KEY_LEN, 1216);
    assert_eq!(CIPHERTEXT_LEN, 1120);
    assert_eq!(SECRET_KEY_LEN, 32);
    assert_eq!(SHARED_SECRET_LEN, 32);

    let (sk, pk) = kem::from_seed(&[3u8; 32]);
    let pk_bytes = pk.as_bytes().to_vec();
    let (ct, _) = citrate_pqc::hazmat::xwing_encapsulate_derand(&pk, &[5u8; 64]).unwrap();
    let ct_bytes = ct.as_bytes().to_vec();
    let sk_bytes = sk.as_seed_bytes().to_vec();

    // Longer inputs keep the valid prefix, so only the length can be the reason.
    let long = |base: &[u8], n: usize| -> Vec<u8> {
        let mut v = base.to_vec();
        v.resize(n, 0x09);
        v.truncate(n);
        v
    };

    for n in 0..=2 * PUBLIC_KEY_LEN {
        let r = HybridPublicKey::from_bytes(&long(&pk_bytes, n));
        if n == PUBLIC_KEY_LEN {
            assert_eq!(r.unwrap(), pk);
        } else {
            assert_eq!(r.err(), Some(PqcError::InvalidLength), "pk len {n}");
        }
    }
    for n in 0..=2 * CIPHERTEXT_LEN {
        let r = KemCiphertext::from_bytes(&long(&ct_bytes, n));
        if n == CIPHERTEXT_LEN {
            assert_eq!(r.unwrap(), ct);
        } else {
            assert_eq!(r.err(), Some(PqcError::InvalidLength), "ct len {n}");
        }
    }
    for n in 0..=4 * SECRET_KEY_LEN {
        let r = HybridSecretKey::from_bytes(&long(&sk_bytes, n));
        if n == SECRET_KEY_LEN {
            assert_eq!(r.unwrap().as_seed_bytes(), sk.as_seed_bytes());
        } else {
            assert!(matches!(r, Err(PqcError::InvalidLength)), "sk len {n}");
        }
    }

    // Component APIs follow the same rule.
    let (ek, dk) = mlkem768::keygen_internal(&[1u8; 32], &[2u8; 32]);
    let (c, _) = mlkem768::encaps_internal(&ek, &[4u8; 32]).unwrap();
    for n in [0usize, 1, 1183, 1185, 2400] {
        assert_eq!(
            mlkem768::encaps_internal(&long(&ek, n), &[4u8; 32]).err(),
            Some(PqcError::InvalidLength)
        );
        assert!(!mlkem768::check_encapsulation_key(&long(&ek, n)));
    }
    for n in [0usize, 1, 2399, 2401, 4800] {
        assert!(matches!(
            mlkem768::decaps(&long(dk.as_slice(), n), &c),
            Err(PqcError::InvalidLength)
        ));
        assert!(!mlkem768::check_decapsulation_key(&long(dk.as_slice(), n)));
    }
    for n in [0usize, 1, 1087, 1089, 1120] {
        assert!(matches!(
            mlkem768::decaps(dk.as_slice(), &long(&c, n)),
            Err(PqcError::InvalidLength)
        ));
    }
}

#[test]
fn kem_alg_codes_are_fixed() {
    assert_eq!(KemAlg::XWing768 as u8, 0x01);
    assert_eq!(KemAlg::MlKem768 as u8, 0x02);
    assert_eq!(KemAlg::try_from(0x01), Ok(KemAlg::XWing768));
    assert_eq!(KemAlg::try_from(0x02), Ok(KemAlg::MlKem768));
    for b in (0u8..=255).filter(|b| *b != 1 && *b != 2) {
        assert_eq!(KemAlg::try_from(b), Err(PqcError::UnsupportedVersion(b)));
    }
}
