//! L9-WP18 part 3c properties: the update message is unambiguous (length-prefixed fields, so
//! moving bytes between version and target changes it) and binds the digest; a signature from
//! `release::sign_update` verifies over `release::update_message` and over nothing else.
#![cfg(feature = "sign")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::release;
use citrate_pqc::sig::{self, DualPolicy, PqSigAlg, PqSigningKey};
use proptest::prelude::*;
use rand_core::OsRng;

proptest! {
    #![proptest_config(ProptestConfig { cases: 32, ..ProptestConfig::default() })]

    #[test]
    fn prop_update_message_is_unambiguous(
        a in "[a-z0-9.\\-]{1,12}", b in "[a-z0-9.\\-]{1,12}", split in 1usize..24,
        sha in proptest::array::uniform32(any::<u8>()),
    ) {
        let mut digest = [0u8; 64];
        digest[..32].copy_from_slice(&sha);
        let joined = format!("{a}{b}");
        // Every split keeps both fields non-empty (empty fields are refused, tested below).
        let k = split.clamp(1, joined.len() - 1);
        let (v2, t2) = joined.split_at(k);
        let m1 = release::update_message(&a, &b, &digest).unwrap();
        let m2 = release::update_message(v2, t2, &digest).unwrap();
        prop_assert_eq!(m1 == m2, a == v2 && b == t2);
        let mut d2 = digest;
        d2[63] ^= 1;
        prop_assert_ne!(m1, release::update_message(&a, &b, &d2).unwrap());
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 8, ..ProptestConfig::default() })]

    #[test]
    fn prop_sign_update_verifies_only_its_own_message(
        version in "[0-9]\\.[0-9]\\.[0-9]", target in "[a-z]{3,8}-[a-z0-9_]{3,8}",
        flip in 0usize..64,
    ) {
        let ed_seed = [5u8; 32];
        let (pq, pq_pk) = PqSigningKey::generate(PqSigAlg::MlDsa65, &mut OsRng).unwrap();
        let digest = [9u8; 64];
        let d = release::sign_update(&ed_seed, &pq, &version, &target, &digest, &mut OsRng).unwrap();
        let ed_pk = sig::ed25519_public_key(&ed_seed);
        let msg = release::update_message(&version, &target, &digest).unwrap();
        prop_assert!(sig::verify_dual(DualPolicy::RequireBoth, &msg, &d, &ed_pk, Some(&pq_pk)).is_ok());
        let mut other = digest;
        other[flip] ^= 0x80;
        let bad = release::update_message(&version, &target, &other).unwrap();
        prop_assert!(sig::verify_dual(DualPolicy::RequireBoth, &bad, &d, &ed_pk, Some(&pq_pk)).is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 32, ..ProptestConfig::default() })]

    #[test]
    fn prop_catalog_message_is_unambiguous_and_separate_from_updates(
        a in "[a-z]{1,10}", b in "[a-z]{1,10}", sha in proptest::array::uniform32(any::<u8>()),
    ) {
        let mut digest = [0u8; 64];
        digest[32..].copy_from_slice(&sha);
        let ma = release::catalog_message(&a, &digest).unwrap();
        prop_assert_eq!(ma == release::catalog_message(&b, &digest).unwrap(), a == b);
        // Never equal to an update message (different domains).
        prop_assert_ne!(ma, release::update_message(&a, &b, &digest).unwrap());
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 6, ..ProptestConfig::default() })]

    #[test]
    fn prop_sign_catalog_verifies_only_its_own_catalog(name in "[a-z]{3,10}") {
        let ed_seed = [6u8; 32];
        let (pq, pq_pk) = PqSigningKey::generate(PqSigAlg::MlDsa65, &mut OsRng).unwrap();
        let digest = [7u8; 64];
        let d = release::sign_catalog(&ed_seed, &pq, &name, &digest, &mut OsRng).unwrap();
        let ed_pk = sig::ed25519_public_key(&ed_seed);
        let msg = release::catalog_message(&name, &digest).unwrap();
        prop_assert!(sig::verify_dual(DualPolicy::RequireBoth, &msg, &d, &ed_pk, Some(&pq_pk)).is_ok());
        let other = release::catalog_message(&format!("{name}x"), &digest).unwrap();
        prop_assert!(sig::verify_dual(DualPolicy::RequireBoth, &other, &d, &ed_pk, Some(&pq_pk)).is_err());
    }
}
