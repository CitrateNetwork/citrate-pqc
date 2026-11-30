//! L9-WP18 part 3a properties: a key loaded with `PqSigningKey::from_seed` is a pure function of
//! its seed, and `export_seed` round-trips it (the key ceremony backs a key up and loads it again).
#![cfg(feature = "sign")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::sig::{PqSigAlg, PqSigningKey};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    #[test]
    fn prop_from_seed_is_deterministic_and_round_trips(
        seed in proptest::collection::vec(any::<u8>(), 32),
    ) {
        prop_assume!(seed.iter().any(|b| *b != 0));
        let (a, pk_a) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &seed).unwrap();
        let (b, pk_b) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &seed).unwrap();
        prop_assert_eq!(&pk_a, &pk_b);
        prop_assert_eq!(a.alg(), PqSigAlg::MlDsa65);
        prop_assert_eq!(b.public_key().unwrap(), pk_a.clone());
        let exported = a.export_seed();
        prop_assert_eq!(exported.as_slice(), seed.as_slice());
    }

    #[test]
    fn prop_one_bit_of_seed_changes_the_public_key(
        seed in proptest::collection::vec(any::<u8>(), 32),
        pos in 0usize..32, bit in 0u8..8,
    ) {
        prop_assume!(seed.iter().any(|b| *b != 0));
        let mut other = seed.clone();
        other[pos] ^= 1 << bit;
        prop_assume!(other.iter().any(|b| *b != 0));
        let (_, pk) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &seed).unwrap();
        let (_, pk2) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &other).unwrap();
        prop_assert_ne!(pk, pk2);
    }
}
