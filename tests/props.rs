//! L9-WP04 property tests for CPE-1 and CPS-1 (proptest).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::envelope::{self, Domain};
use citrate_pqc::kem;
use citrate_pqc::sym::{self, SymKey};
use proptest::prelude::*;

const D: Domain = Domain {
    magic: *b"CITRPRP\0",
    hkdf_info: b"citrate.test.props.kek.v1",
};

proptest! {
    // Each CPE-1 case runs one X-Wing key generation, encapsulation and
    // decapsulation, so the case count is lower than the KEM properties.
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    /// Any key, aad and plaintext: open(seal(x)) == x, for both formats.
    #[test]
    fn prop_seal_open(
        seed in any::<[u8; 32]>(),
        k in any::<[u8; 32]>(),
        aad in proptest::collection::vec(any::<u8>(), 0..64),
        pt in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let (sk, pk) = kem::from_seed(&seed);
        let blob = envelope::seal(&pk, &D, &aad, &pt).unwrap();
        let opened = envelope::open(&sk, &D, &aad, &blob).unwrap();
        prop_assert_eq!(opened.as_slice(), pt.as_slice());
        let key = SymKey::from_bytes(&k).unwrap();
        let v = sym::seal_value(&key, &aad, &pt).unwrap();
        let opened = sym::open_value(&key, &aad, &v).unwrap();
        prop_assert_eq!(opened.as_slice(), pt.as_slice());
    }

    /// Flipping any one bit anywhere in a sealed object makes open fail.
    #[test]
    fn prop_any_bitflip_fails(
        seed in any::<[u8; 32]>(),
        k in any::<[u8; 32]>(),
        pt in proptest::collection::vec(any::<u8>(), 0..256),
        pos in any::<usize>(),
        bit in 0u8..8,
    ) {
        let (sk, pk) = kem::from_seed(&seed);
        let mut blob = envelope::seal(&pk, &D, b"aad", &pt).unwrap();
        let i = pos % blob.len();
        blob[i] ^= 1 << bit;
        prop_assert!(envelope::open(&sk, &D, b"aad", &blob).is_err());
        let key = SymKey::from_bytes(&k).unwrap();
        let mut v = sym::seal_value(&key, b"aad", &pt).unwrap();
        let j = pos % v.len();
        v[j] ^= 1 << bit;
        prop_assert!(sym::open_value(&key, b"aad", &v).is_err());
    }
}
