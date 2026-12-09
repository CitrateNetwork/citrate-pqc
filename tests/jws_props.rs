//! `jws` properties: no input panics; a pinned token verifies only as signed; any change to the
//! ML-DSA-65 signature, its header or the payload is refused; pin parsing round-trips.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use citrate_pqc::jws::{self, JwsError, PqPin, PqPinSet};
use proptest::prelude::*;
use std::sync::OnceLock;

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

struct Fixture {
    pins: PqPinSet,
    pin: String,
    sk: libcrux_ml_dsa::ml_dsa_65::MLDSA65SigningKey,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let kp = libcrux_ml_dsa::ml_dsa_65::generate_key_pair([42u8; 32]);
        let pin = format!("citrate-pq-p:{}", b64(kp.verification_key.as_slice()));
        Fixture {
            pins: PqPinSet::parse(&pin).unwrap(),
            pin,
            sk: kp.signing_key,
        }
    })
}

fn token(claims: &[u8]) -> (String, String) {
    let f = fixture();
    let payload = b64(claims);
    let compact = format!(
        "{}.{payload}.{}",
        b64(br#"{"alg":"RS256","kid":"r1","typ":"JWT"}"#),
        b64(&[1u8; 384])
    );
    let prot = b64(br#"{"alg":"ML-DSA-65","kid":"citrate-pq-p","typ":"JWT"}"#);
    let sig = libcrux_ml_dsa::ml_dsa_65::sign(
        &f.sk,
        format!("{prot}.{payload}").as_bytes(),
        b"",
        [3u8; 32],
    )
    .unwrap();
    (compact, format!("{prot}.{}", b64(sig.as_slice())))
}

fn ok_classical(_: &str) -> Result<(), ()> {
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn arbitrary_strings_never_panic(a in ".{0,200}", b in ".{0,200}", pin in ".{0,200}") {
        let _ = PqPinSet::parse(&pin);
        let _ = jws::verify_dual_compact(&a, &b, &fixture().pins, ok_classical);
    }

    #[test]
    fn signed_claims_verify_and_any_payload_change_is_refused(
        claims in proptest::collection::vec(any::<u8>(), 1..256),
        flip in any::<usize>(),
    ) {
        let (compact, detached) = token(&claims);
        prop_assert!(jws::verify_dual_compact(&compact, &detached, &fixture().pins, ok_classical).is_ok());
        let mut other = claims.clone();
        let i = flip % other.len();
        other[i] ^= 0x01;
        let (compact2, _) = token(&other);
        prop_assert_eq!(
            jws::verify_dual_compact(&compact2, &detached, &fixture().pins, ok_classical).unwrap_err(),
            JwsError::Signature
        );
    }

    #[test]
    fn any_signature_byte_change_is_refused(at in 0usize..3309, bit in 0u8..8) {
        let (compact, detached) = token(b"{\"sub\":\"u\"}");
        let (prot, sig) = detached.split_once('.').unwrap();
        let mut raw = URL_SAFE_NO_PAD.decode(sig).unwrap();
        raw[at] ^= 1 << bit;
        let tampered = format!("{prot}.{}", b64(&raw));
        prop_assert!(jws::verify_dual_compact(&compact, &tampered, &fixture().pins, ok_classical).is_err());
    }

    #[test]
    fn a_classical_failure_always_refuses(claims in proptest::collection::vec(any::<u8>(), 1..64)) {
        let (compact, detached) = token(&claims);
        prop_assert_eq!(
            jws::verify_dual_compact(&compact, &detached, &fixture().pins, |_: &str| Err::<(), _>(())).unwrap_err(),
            JwsError::Signature
        );
    }

    #[test]
    fn cosign_compact_always_verifies_under_its_own_pin(
        seed in proptest::array::uniform32(1u8..),
        claims in proptest::collection::vec(any::<u8>(), 1..128),
    ) {
        use citrate_pqc::sig::{PqSigAlg, PqSigningKey};
        let (key, pk) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &seed).unwrap();
        let (compact, _) = token(&claims);
        let detached = jws::cosign_compact(&compact, "citrate-pq-q", &key, &mut rand_core::OsRng).unwrap();
        let pins = PqPinSet::parse(&format!("citrate-pq-q:{}", b64(&pk))).unwrap();
        prop_assert!(jws::verify_dual_compact(&compact, &detached, &pins, ok_classical).is_ok());
        prop_assert_eq!(
            jws::verify_dual_compact(&compact, &detached, &fixture().pins, ok_classical).unwrap_err(),
            JwsError::UnpinnedKey
        );
    }

    #[test]
    fn pin_parse_round_trips_kid_and_key(kid in "[a-z0-9-]{1,64}") {
        let f = fixture();
        let key = f.pin.split_once(':').unwrap().1;
        let set = PqPinSet::parse(&format!(" {kid}:{key} ")).unwrap();
        let pin: &PqPin = &set.pins()[0];
        prop_assert_eq!(pin.kid(), kid.as_str());
        prop_assert_eq!(b64(pin.public_key()), key);
        let from_build = PqPinSet::from_build_value(Some(&format!("{kid}:{key}"))).unwrap();
        prop_assert_eq!(from_build, set);
    }
}
