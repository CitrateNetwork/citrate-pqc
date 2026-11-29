//! L9-WP06 property: any single bit flip in either half, or in the message,
//! fails RequireBoth (both algorithms). 16 cases: an SLH-DSA-SHA2-128s
//! signature costs about 10 s in the test profile.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::sig::{self, DualPolicy, PqSigAlg, PqSigningKey};
use proptest::prelude::*;
use rand_core::OsRng;

proptest! {
    #![proptest_config(ProptestConfig { cases: 16, ..ProptestConfig::default() })]

    #[test]
    fn prop_any_bitflip_fails_both_algs(slh in any::<bool>(), which in 0u8..3, pos in any::<usize>(), bit in 0u8..8,
                                        msg in proptest::collection::vec(any::<u8>(), 1..64)) {
        let alg = if slh { PqSigAlg::SlhDsaSha2_128s } else { PqSigAlg::MlDsa65 };
        let ed_seed = [9u8; 32];
        let ed_pk = sig::ed25519_public_key(&ed_seed);
        let (pq, pq_pk) = PqSigningKey::generate(alg, &mut OsRng).unwrap();
        let mut d = sig::sign_dual(&ed_seed, &pq, &msg, &mut OsRng).unwrap();
        let mut m = msg.clone();
        match which {
            0 => { let i = pos % 64; d.classical_ed25519[i] ^= 1 << bit; }
            1 => { let i = pos % d.pq.len(); d.pq[i] ^= 1 << bit; }
            _ => { let i = pos % m.len(); m[i] ^= 1 << bit; }
        }
        prop_assert!(sig::verify_dual(DualPolicy::RequireBoth, &m, &d, &ed_pk, Some(&pq_pk)).is_err());
    }
}
