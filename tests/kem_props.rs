//! Property tests for X-Wing (proptest, 10 000 cases each).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::kem::{self, KemCiphertext, CIPHERTEXT_LEN};
use common::FixedRng;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig { cases: 10_000, ..ProptestConfig::default() })]

    /// Any seed and any encapsulation randomness: both sides agree.
    #[test]
    fn prop_roundtrip(seed in any::<[u8; 32]>(), m in any::<[u8; 32]>(), ek in any::<[u8; 32]>()) {
        let (sk, pk) = kem::from_seed(&seed);
        let mut eseed = [0u8; 64];
        eseed[..32].copy_from_slice(&m);
        eseed[32..].copy_from_slice(&ek);
        let mut rng = FixedRng::new(&eseed);
        let (ct, ss) = kem::encapsulate(&pk, &mut rng).unwrap();
        let ct2 = KemCiphertext::from_bytes(ct.as_bytes()).unwrap();
        let ss2 = kem::decapsulate(&sk, &ct2).unwrap();
        prop_assert_eq!(ss.as_bytes(), ss2.as_bytes());
    }

    /// Flipping any one bit of a valid ciphertext gives a different 32-byte
    /// secret (ML-KEM implicit rejection for ct_M, the combiner for ct_X), and
    /// never an error or a panic.
    #[test]
    fn prop_flip_any_byte_changes_secret(
        seed in any::<[u8; 32]>(),
        m in any::<[u8; 32]>(),
        ek in any::<[u8; 32]>(),
        idx in 0usize..CIPHERTEXT_LEN,
        bit in 0u8..8,
    ) {
        let (sk, pk) = kem::from_seed(&seed);
        let mut eseed = [0u8; 64];
        eseed[..32].copy_from_slice(&m);
        eseed[32..].copy_from_slice(&ek);
        let mut rng = FixedRng::new(&eseed);
        let (ct, ss) = kem::encapsulate(&pk, &mut rng).unwrap();
        let mut bytes = *ct.as_bytes();
        bytes[idx] ^= 1 << bit;
        let flipped = KemCiphertext::from_bytes(&bytes).unwrap();
        let ss2 = kem::decapsulate(&sk, &flipped).unwrap();
        prop_assert_eq!(ss2.as_bytes().len(), 32);
        prop_assert_ne!(ss.as_bytes(), ss2.as_bytes());
    }
}

/// Fresh keys from the OS RNG round trip too (the production path).
#[test]
fn os_rng_roundtrip() {
    let mut rng = rand_core::OsRng;
    for _ in 0..64 {
        let (sk, pk) = kem::generate(&mut rng);
        let (ct, ss) = kem::encapsulate(&pk, &mut rng).unwrap();
        assert_eq!(kem::decapsulate(&sk, &ct).unwrap(), ss);
        let (sk2, _) = kem::try_generate(&mut rng).unwrap();
        assert_ne!(
            kem::decapsulate(&sk2, &ct).unwrap(),
            ss,
            "another key never agrees"
        );
    }
}
