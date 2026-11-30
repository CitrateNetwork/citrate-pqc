//! L9-WP19 part 2: the frozen dual-signature golden (`golden/sig-dual-v1.json`,
//! written once by `golden_gen_sig.rs`) verifies through the public
//! `sig::verify_dual`, for ML-DSA-65 and SLH-DSA-SHA2-128s, and every policy
//! rule holds on it: RequireBoth accepts, a pinned key refuses ClassicalOnly,
//! relabelling the PQ algorithm or editing any half or the message fails. If
//! this test ever fails, the dual-signature format changed and every signature
//! already issued would stop verifying.
#![cfg(feature = "sig")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::sig::{self, DualPolicy, DualSignature, PqSigAlg, DUAL_CONTEXT};
use citrate_pqc::PqcError;
use common::{read_golden, unhex, unhex_n};

struct Case {
    sig: DualSignature,
    pq_pk: Vec<u8>,
}

fn load() -> (Vec<u8>, [u8; 32], Vec<Case>) {
    let g: serde_json::Value = serde_json::from_str(&read_golden("sig-dual-v1.json")).unwrap();
    let s = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap().to_string();
    assert_eq!(
        unhex(&s(&g, "context")),
        DUAL_CONTEXT,
        "context string is frozen"
    );
    let msg = unhex(&s(&g, "msg"));
    let ed_pk: [u8; 32] = unhex_n(&s(&g, "ed25519_pk"));
    let cases = g["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Case {
            sig: DualSignature {
                classical_ed25519: unhex_n(&s(c, "classical_ed25519")),
                pq_alg: PqSigAlg::try_from(c["pq_alg"].as_u64().unwrap() as u8).unwrap(),
                pq: unhex(&s(c, "pq")),
            },
            pq_pk: unhex(&s(c, "pq_pk")),
        })
        .collect();
    (msg, ed_pk, cases)
}

#[test]
fn golden_dual_v1_verifies() {
    let (msg, ed_pk, cases) = load();
    let algs: Vec<PqSigAlg> = cases.iter().map(|c| c.sig.pq_alg).collect();
    assert_eq!(algs, vec![PqSigAlg::MlDsa65, PqSigAlg::SlhDsaSha2_128s]);
    for c in &cases {
        assert_eq!(c.pq_pk.len(), c.sig.pq_alg.public_key_len());
        assert_eq!(c.sig.pq.len(), c.sig.pq_alg.signature_len());
        sig::verify_dual(
            DualPolicy::RequireBoth,
            &msg,
            &c.sig,
            &ed_pk,
            Some(&c.pq_pk),
        )
        .unwrap_or_else(|e| panic!("{:?}: {e:?}", c.sig.pq_alg));
        // Ed25519 alone verifies for a verifier with no PQ key pinned yet.
        sig::verify_dual(DualPolicy::ClassicalOnly, &msg, &c.sig, &ed_pk, None).unwrap();
    }
}

#[test]
fn golden_dual_v1_policy_rules_hold() {
    let (msg, ed_pk, cases) = load();
    for c in &cases {
        // A pinned PQ key refuses the classical-only policy (no downgrade).
        assert!(matches!(
            sig::verify_dual(
                DualPolicy::ClassicalOnly,
                &msg,
                &c.sig,
                &ed_pk,
                Some(&c.pq_pk)
            ),
            Err(PqcError::Policy(_))
        ));
        // RequireBoth without a pinned PQ key is refused.
        assert!(matches!(
            sig::verify_dual(DualPolicy::RequireBoth, &msg, &c.sig, &ed_pk, None),
            Err(PqcError::Policy(_))
        ));
        // Each edit fails: the message, the Ed25519 half, the PQ half, an empty PQ half.
        let mut m = msg.clone();
        m[0] ^= 1;
        assert!(
            sig::verify_dual(DualPolicy::RequireBoth, &m, &c.sig, &ed_pk, Some(&c.pq_pk)).is_err()
        );
        let mut d = c.sig.clone();
        d.classical_ed25519[0] ^= 1;
        assert!(
            sig::verify_dual(DualPolicy::RequireBoth, &msg, &d, &ed_pk, Some(&c.pq_pk)).is_err()
        );
        let mut d = c.sig.clone();
        let last = d.pq.len() - 1;
        d.pq[last] ^= 1;
        assert!(
            sig::verify_dual(DualPolicy::RequireBoth, &msg, &d, &ed_pk, Some(&c.pq_pk)).is_err()
        );
        let mut d = c.sig.clone();
        d.pq.clear();
        assert!(
            sig::verify_dual(DualPolicy::RequireBoth, &msg, &d, &ed_pk, Some(&c.pq_pk)).is_err()
        );
    }
    // Relabelling: the Ed25519 half signs the algorithm byte, so moving the
    // ML-DSA case's halves under the SLH-DSA code fails even classical-only.
    let mut d = cases[0].sig.clone();
    d.pq_alg = PqSigAlg::SlhDsaSha2_128s;
    assert_eq!(
        sig::verify_dual(DualPolicy::ClassicalOnly, &msg, &d, &ed_pk, None),
        Err(PqcError::Authentication)
    );
}
