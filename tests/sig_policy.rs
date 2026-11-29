//! L9-WP06 dual-signature policy tests (lane 3.1 `sig`, E15.8).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::sig::{self, DualPolicy, DualSignature, PqSigAlg, PqSigningKey, DUAL_CONTEXT};
use citrate_pqc::PqcError;
use rand_core::OsRng;

const MSG: &[u8] = b"release feed 0.6.0 manifest";

struct Signer {
    ed_seed: [u8; 32],
    ed_pk: [u8; 32],
    pq: PqSigningKey,
    pq_pk: Vec<u8>,
}

fn signer(alg: PqSigAlg) -> Signer {
    let ed_seed = [7u8; 32];
    let ed_pk = sig::ed25519_public_key(&ed_seed);
    let (pq, pq_pk) = PqSigningKey::generate(alg, &mut OsRng).unwrap();
    Signer {
        ed_seed,
        ed_pk,
        pq,
        pq_pk,
    }
}

fn signed(s: &Signer, msg: &[u8]) -> DualSignature {
    sig::sign_dual(&s.ed_seed, &s.pq, msg, &mut OsRng).unwrap()
}

#[test]
fn require_both_accepts_both_valid_halves() {
    for alg in [PqSigAlg::MlDsa65, PqSigAlg::SlhDsaSha2_128s] {
        let s = signer(alg);
        let d = signed(&s, MSG);
        assert_eq!(d.pq_alg, alg);
        assert_eq!(d.pq.len(), alg.signature_len());
        sig::verify_dual(DualPolicy::RequireBoth, MSG, &d, &s.ed_pk, Some(&s.pq_pk)).unwrap();
    }
}

#[test]
fn require_both_rejects_each_single_half() {
    for alg in [PqSigAlg::MlDsa65, PqSigAlg::SlhDsaSha2_128s] {
        let s = signer(alg);
        let good = signed(&s, MSG);
        let need_pq = Err(PqcError::Policy("pq signature required"));
        // Ed25519 valid, PQ half invalid.
        let mut bad_pq = good.clone();
        bad_pq.pq[10] ^= 1;
        assert_eq!(
            sig::verify_dual(
                DualPolicy::RequireBoth,
                MSG,
                &bad_pq,
                &s.ed_pk,
                Some(&s.pq_pk)
            ),
            need_pq
        );
        // Ed25519 valid, PQ half missing.
        let mut no_pq = good.clone();
        no_pq.pq.clear();
        assert_eq!(
            sig::verify_dual(
                DualPolicy::RequireBoth,
                MSG,
                &no_pq,
                &s.ed_pk,
                Some(&s.pq_pk)
            ),
            need_pq
        );
        // No pinned PQ key at all.
        assert_eq!(
            sig::verify_dual(DualPolicy::RequireBoth, MSG, &good, &s.ed_pk, None),
            need_pq
        );
        // PQ valid, Ed25519 half invalid.
        let mut bad_ed = good.clone();
        bad_ed.classical_ed25519[3] ^= 1;
        assert_eq!(
            sig::verify_dual(
                DualPolicy::RequireBoth,
                MSG,
                &bad_ed,
                &s.ed_pk,
                Some(&s.pq_pk)
            ),
            Err(PqcError::Authentication)
        );
        // Another message.
        assert!(sig::verify_dual(
            DualPolicy::RequireBoth,
            b"other",
            &good,
            &s.ed_pk,
            Some(&s.pq_pk)
        )
        .is_err());
    }
}

#[test]
fn classical_only_ignores_pq_field() {
    let s = signer(PqSigAlg::MlDsa65);
    let mut d = signed(&s, MSG);
    sig::verify_dual(DualPolicy::ClassicalOnly, MSG, &d, &s.ed_pk, None).unwrap();
    d.pq = vec![0u8; 5];
    sig::verify_dual(DualPolicy::ClassicalOnly, MSG, &d, &s.ed_pk, None).unwrap();
    d.classical_ed25519[0] ^= 1;
    assert_eq!(
        sig::verify_dual(DualPolicy::ClassicalOnly, MSG, &d, &s.ed_pk, None),
        Err(PqcError::Authentication)
    );
}

/// A pinned PQ key never verifies under ClassicalOnly: the pin decides the
/// policy, so a caller cannot downgrade by passing the weaker one.
#[test]
fn classical_only_with_a_pinned_pq_key_is_refused() {
    let s = signer(PqSigAlg::MlDsa65);
    let d = signed(&s, MSG);
    assert!(matches!(
        sig::verify_dual(DualPolicy::ClassicalOnly, MSG, &d, &s.ed_pk, Some(&s.pq_pk)),
        Err(PqcError::Policy(_))
    ));
}

#[test]
fn no_either_mode_exists() {
    // Compile-time: the policy enum has exactly two variants, and neither means "either".
    fn exhaustive(p: DualPolicy) -> u8 {
        match p {
            DualPolicy::ClassicalOnly => 0,
            DualPolicy::RequireBoth => 1,
        }
    }
    assert_eq!(
        exhaustive(DualPolicy::ClassicalOnly) + exhaustive(DualPolicy::RequireBoth),
        1
    );
}

#[test]
fn halves_are_bound_to_the_algorithm_and_the_context() {
    let s = signer(PqSigAlg::MlDsa65);
    let d = signed(&s, MSG);
    // Relabelling the PQ algorithm breaks the Ed25519 half (it signs the label).
    let mut relabel = d.clone();
    relabel.pq_alg = PqSigAlg::SlhDsaSha2_128s;
    assert!(sig::verify_dual(DualPolicy::ClassicalOnly, MSG, &relabel, &s.ed_pk, None).is_err());
    // A pinned key of the wrong algorithm is a policy error, not a crash.
    let slh = signer(PqSigAlg::SlhDsaSha2_128s);
    assert!(matches!(
        sig::verify_dual(DualPolicy::RequireBoth, MSG, &d, &s.ed_pk, Some(&slh.pq_pk)),
        Err(PqcError::Policy(_))
    ));
    // The PQ half is a plain FIPS 204 signature under the dual context.
    assert!(citrate_pqc::hazmat::mldsa65_verify(
        &s.pq_pk,
        MSG,
        DUAL_CONTEXT,
        &d.pq
    ));
    assert!(!citrate_pqc::hazmat::mldsa65_verify(
        &s.pq_pk, MSG, b"", &d.pq
    ));
}

#[test]
fn alg_codes_are_fixed() {
    assert_eq!(PqSigAlg::MlDsa65 as u8, 0x01);
    assert_eq!(PqSigAlg::SlhDsaSha2_128s as u8, 0x02);
    assert_eq!(PqSigAlg::try_from(0x01), Ok(PqSigAlg::MlDsa65));
    assert_eq!(
        PqSigAlg::try_from(0x03),
        Err(PqcError::UnsupportedVersion(0x03))
    );
    assert_eq!(PqSigAlg::MlDsa65.public_key_len(), 1952);
    assert_eq!(PqSigAlg::MlDsa65.signature_len(), 3309);
    assert_eq!(PqSigAlg::SlhDsaSha2_128s.public_key_len(), 32);
    assert_eq!(PqSigAlg::SlhDsaSha2_128s.signature_len(), 7856);
}
