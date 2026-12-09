//! `jws` (CONSUMER-VERIFIERS, owner rounds 3/6/7): the ML-DSA-65 half of the identity
//! authority's dual-signed tokens, checked against a build-time pin.
//!
//! - golden/jws-dual-v1.json: a token signed once by node:crypto (RSA-3072 RS256 + ML-DSA-65,
//!   OpenSSL 3.5), the same calls citrate-identity's signer makes (ts/test/jws-golden-gen.ts).
//!   The Rust verifier accepts it, which cross-checks the two implementations.
//! - Fresh tokens signed here with libcrux ML-DSA-65 for each refusal the API promises.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use citrate_pqc::jws::{self, JwsError, PqPin, PqPinSet, MAX_PINS, PIN_ENV};
use common::read_golden;
use serde_json::{json, Value};

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn golden() -> Value {
    serde_json::from_str(&read_golden("jws-dual-v1.json")).unwrap()
}

/// A classical stand-in: the caller's RS256 verifier. The real one checks the RSA signature
/// and the claims; here it only records what it was given and returns `ok`.
fn classical(ok: bool) -> impl FnOnce(&str) -> Result<String, &'static str> {
    move |compact| {
        if ok {
            Ok(compact.to_owned())
        } else {
            Err("rs256 failed")
        }
    }
}

struct Signer {
    kid: String,
    pk: Vec<u8>,
    sk: libcrux_ml_dsa::ml_dsa_65::MLDSA65SigningKey,
}

fn signer(seed: u8, kid: &str) -> Signer {
    let kp = libcrux_ml_dsa::ml_dsa_65::generate_key_pair([seed; 32]);
    Signer {
        kid: kid.to_owned(),
        pk: kp.verification_key.as_slice().to_vec(),
        sk: kp.signing_key,
    }
}

impl Signer {
    fn pin(&self) -> String {
        format!("{}:{}", self.kid, b64(&self.pk))
    }

    fn sign_raw(&self, header: &Value, payload_b64: &str, ctx: &[u8]) -> String {
        let prot = b64(header.to_string().as_bytes());
        let input = format!("{prot}.{payload_b64}");
        let sig =
            libcrux_ml_dsa::ml_dsa_65::sign(&self.sk, input.as_bytes(), ctx, [7u8; 32]).unwrap();
        format!("{prot}.{}", b64(sig.as_slice()))
    }

    fn cosign(&self, compact: &str) -> String {
        let payload = compact.split('.').nth(1).unwrap();
        self.sign_raw(
            &json!({"alg": "ML-DSA-65", "kid": self.kid, "typ": "JWT"}),
            payload,
            b"",
        )
    }
}

/// A compact token with an RS256 header. The RSA signature bytes are a placeholder: the
/// classical stand-in decides the classical result.
fn compact_with(header: &Value, claims: &Value) -> String {
    format!(
        "{}.{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims.to_string().as_bytes()),
        b64(&[0x5a; 384])
    )
}

fn compact() -> String {
    compact_with(
        &json!({"alg": "RS256", "kid": "citrate-rsa-1", "typ": "JWT"}),
        &json!({"iss": "https://auth.citrate.ai", "sub": "u1", "aud": "core"}),
    )
}

#[test]
fn pin_env_name_is_frozen() {
    assert_eq!(PIN_ENV, "CITRATE_IDENTITY_PQ_PIN");
    assert_eq!(MAX_PINS, 2);
}

#[test]
fn golden_node_token_verifies_under_its_pin() {
    let g = golden();
    let pins = PqPinSet::parse(g["pin"].as_str().unwrap()).unwrap();
    assert_eq!(pins.pins().len(), 1);
    let pin: &PqPin = &pins.pins()[0];
    assert_eq!(pin.kid(), g["pq_kid"].as_str().unwrap());
    let jwk_pub = URL_SAFE_NO_PAD
        .decode(g["pq_jwk"]["pub"].as_str().unwrap())
        .unwrap();
    assert_eq!(pin.public_key(), jwk_pub.as_slice());
    let compact = g["id_token"].as_str().unwrap();
    let out = jws::verify_dual_compact(
        compact,
        g["citrate_pq_sig"].as_str().unwrap(),
        &pins,
        classical(true),
    )
    .unwrap();
    assert_eq!(
        out.claims, compact,
        "the classical verifier saw exactly the compact token"
    );
    assert_eq!(out.pq_kid, g["pq_kid"].as_str().unwrap());
    assert_eq!(out.rsa_kid, g["rsa_kid"].as_str().unwrap());
}

#[test]
fn golden_token_is_refused_when_the_classical_half_fails() {
    let g = golden();
    let pins = PqPinSet::parse(g["pin"].as_str().unwrap()).unwrap();
    let err = jws::verify_dual_compact(
        g["id_token"].as_str().unwrap(),
        g["citrate_pq_sig"].as_str().unwrap(),
        &pins,
        classical(false),
    )
    .unwrap_err();
    assert_eq!(err, JwsError::Signature);
}

#[test]
fn golden_token_is_refused_under_another_pinned_key_with_the_same_kid() {
    let g = golden();
    let other = signer(9, g["pq_kid"].as_str().unwrap());
    let pins = PqPinSet::parse(&other.pin()).unwrap();
    let err = jws::verify_dual_compact(
        g["id_token"].as_str().unwrap(),
        g["citrate_pq_sig"].as_str().unwrap(),
        &pins,
        classical(true),
    )
    .unwrap_err();
    assert_eq!(err, JwsError::Signature);
}

#[test]
fn golden_pq_entry_does_not_verify_over_another_payload() {
    let g = golden();
    let pins = PqPinSet::parse(g["pin"].as_str().unwrap()).unwrap();
    let id = g["id_token"].as_str().unwrap();
    let mut parts: Vec<&str> = id.split('.').collect();
    let swapped = b64(br#"{"iss":"https://auth.citrate.ai","sub":"attacker"}"#);
    parts[1] = &swapped;
    let err = jws::verify_dual_compact(
        &parts.join("."),
        g["citrate_pq_sig"].as_str().unwrap(),
        &pins,
        classical(true),
    )
    .unwrap_err();
    assert_eq!(err, JwsError::Signature);
}

#[test]
fn empty_or_missing_pin_is_not_pinned() {
    assert_eq!(PqPinSet::parse("").unwrap_err(), JwsError::NotPinned);
    assert_eq!(PqPinSet::parse("  \n").unwrap_err(), JwsError::NotPinned);
    assert_eq!(
        PqPinSet::from_build_value(None).unwrap_err(),
        JwsError::NotPinned
    );
    assert_eq!(
        PqPinSet::from_build_value(Some("")).unwrap_err(),
        JwsError::NotPinned
    );
    let msg = JwsError::NotPinned.to_string();
    assert!(msg.contains("CITRATE_IDENTITY_PQ_PIN"), "{msg}");
    assert!(msg.contains("refused"), "{msg}");
}

#[test]
fn malformed_pins_are_refused() {
    let s = signer(1, "k1");
    let key = b64(&s.pk);
    for bad in [
        "k1".to_owned(),
        format!(":{key}"),
        format!("k1:{}", &key[..key.len() - 4]),
        format!("k1:{key}="),
        format!("k1:{}", b64(&s.pk[..1951])),
        format!("k1:{key},k1:{key}"),
        format!("a:{key},b:{key},c:{key}"),
        format!("k 1:{key}"),
        format!("{}:{key}", "k".repeat(129)),
        format!("k1:{}", key.replace('-', "+")),
    ] {
        match PqPinSet::parse(&bad) {
            Err(JwsError::BadPin(_)) => {}
            other => panic!("{bad:.40}: {other:?}"),
        }
    }
    let two = PqPinSet::parse(&format!("{},{}", s.pin(), signer(2, "k2").pin())).unwrap();
    assert_eq!(two.pins().len(), 2);
    assert!(
        !format!("{two:?}").contains(&key[..16]),
        "Debug never prints key bytes"
    );
}

#[test]
fn a_fresh_token_verifies_and_either_rotation_key_works() {
    let a = signer(1, "citrate-pq-a");
    let b = signer(2, "citrate-pq-b");
    let pins = PqPinSet::parse(&format!("{},{}", a.pin(), b.pin())).unwrap();
    let c = compact();
    for s in [&a, &b] {
        let out = jws::verify_dual_compact(&c, &s.cosign(&c), &pins, classical(true)).unwrap();
        assert_eq!(out.pq_kid, s.kid);
    }
}

#[test]
fn an_unpinned_kid_is_refused() {
    let a = signer(1, "citrate-pq-a");
    let pins = PqPinSet::parse(&signer(2, "citrate-pq-b").pin()).unwrap();
    let c = compact();
    assert_eq!(
        jws::verify_dual_compact(&c, &a.cosign(&c), &pins, classical(true)).unwrap_err(),
        JwsError::UnpinnedKey
    );
}

#[test]
fn a_missing_pq_half_is_refused() {
    let a = signer(1, "citrate-pq-a");
    let pins = PqPinSet::parse(&a.pin()).unwrap();
    let c = compact();
    for detached in ["", ".", "abc", "a.b.c"] {
        assert!(
            matches!(
                jws::verify_dual_compact(&c, detached, &pins, classical(true)),
                Err(JwsError::Malformed(_))
            ),
            "{detached:?}"
        );
    }
}

#[test]
fn a_pq_signature_with_a_context_or_wrong_length_is_refused() {
    let a = signer(1, "citrate-pq-a");
    let pins = PqPinSet::parse(&a.pin()).unwrap();
    let c = compact();
    let payload = c.split('.').nth(1).unwrap();
    let hdr = json!({"alg": "ML-DSA-65", "kid": "citrate-pq-a", "typ": "JWT"});
    let with_ctx = a.sign_raw(&hdr, payload, b"citrate");
    assert_eq!(
        jws::verify_dual_compact(&c, &with_ctx, &pins, classical(true)).unwrap_err(),
        JwsError::Signature
    );
    let good = a.cosign(&c);
    let (prot, sig) = good.split_once('.').unwrap();
    let mut raw = URL_SAFE_NO_PAD.decode(sig).unwrap();
    raw.pop();
    assert!(matches!(
        jws::verify_dual_compact(&c, &format!("{prot}.{}", b64(&raw)), &pins, classical(true)),
        Err(JwsError::Malformed(_))
    ));
}

#[test]
fn header_rules_are_enforced() {
    let a = signer(1, "citrate-pq-a");
    let pins = PqPinSet::parse(&a.pin()).unwrap();
    let claims = json!({"sub": "u1"});
    // PQ header with extra members, wrong alg, typ mismatch, no kid.
    let c = compact();
    let payload = c.split('.').nth(1).unwrap().to_owned();
    for hdr in [
        json!({"alg": "ML-DSA-65", "kid": "citrate-pq-a", "typ": "JWT", "jwk": {}}),
        json!({"alg": "ML-DSA-65", "kid": "citrate-pq-a", "typ": "JWT", "x": 1}),
        json!({"alg": "ML-DSA-44", "kid": "citrate-pq-a", "typ": "JWT"}),
        json!({"alg": "ML-DSA-65", "kid": "citrate-pq-a", "typ": "at+jwt"}),
        json!({"alg": "ML-DSA-65", "kid": "citrate-pq-a"}),
        json!({"alg": "ML-DSA-65", "typ": "JWT"}),
        json!({"alg": "ML-DSA-65", "kid": "", "typ": "JWT"}),
    ] {
        let d = a.sign_raw(&hdr, &payload, b"");
        assert!(
            matches!(
                jws::verify_dual_compact(&c, &d, &pins, classical(true)),
                Err(JwsError::Malformed(_))
            ),
            "{hdr}"
        );
    }
    // Classical header: not RS256, or a forbidden member.
    for hdr in [
        json!({"alg": "none", "kid": "r", "typ": "JWT"}),
        json!({"alg": "HS256", "kid": "r", "typ": "JWT"}),
        json!({"alg": "RS256", "kid": "r", "typ": "JWT", "jku": "https://x"}),
        json!({"alg": "RS256", "kid": "r", "typ": "JWT", "crit": ["b64"]}),
        json!({"alg": "RS256", "typ": "JWT"}),
    ] {
        let c = compact_with(&hdr, &claims);
        let d = a.cosign(&c);
        assert!(
            matches!(
                jws::verify_dual_compact(&c, &d, &pins, classical(true)),
                Err(JwsError::Malformed(_))
            ),
            "{hdr}"
        );
    }
}

#[test]
fn compact_shape_and_encoding_are_strict() {
    let a = signer(1, "citrate-pq-a");
    let pins = PqPinSet::parse(&a.pin()).unwrap();
    let c = compact();
    let d = a.cosign(&c);
    let parts: Vec<&str> = c.split('.').collect();
    for bad in [
        format!("{}.{}", parts[0], parts[1]),
        format!("{c}.x"),
        format!("{}.{}.", parts[0], parts[1]),
        format!("{}=.{}.{}", parts[0], parts[1], parts[2]),
        format!("{}.{}+.{}", parts[0], parts[1], parts[2]),
    ] {
        assert!(
            matches!(
                jws::verify_dual_compact(&bad, &d, &pins, classical(true)),
                Err(JwsError::Malformed(_))
            ),
            "{bad:.60}"
        );
    }
}

#[test]
fn the_classical_check_runs_even_when_the_pq_half_fails() {
    let a = signer(1, "citrate-pq-a");
    let pins = PqPinSet::parse(&signer(3, "citrate-pq-a").pin()).unwrap();
    let c = compact();
    let mut ran = false;
    let r = jws::verify_dual_compact(&c, &a.cosign(&c), &pins, |_: &str| {
        ran = true;
        Ok::<(), ()>(())
    });
    assert_eq!(r.unwrap_err(), JwsError::Signature);
    assert!(ran, "both halves are evaluated before deciding");
}

#[test]
fn cosign_compact_over_the_golden_id_token_verifies_and_matches_the_authority_header() {
    use citrate_pqc::sig::{PqSigAlg, PqSigningKey};
    let g = golden();
    let id = g["id_token"].as_str().unwrap();
    let (key, pk) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &[5u8; 32]).unwrap();
    let mut rng = rand_core::OsRng;
    let detached = jws::cosign_compact(id, "citrate-pq-test", &key, &mut rng).unwrap();
    let prot = detached.split('.').next().unwrap();
    let hdr: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(prot).unwrap()).unwrap();
    assert_eq!(
        hdr,
        json!({"alg": "ML-DSA-65", "kid": "citrate-pq-test", "typ": "JWT"})
    );
    let pins = PqPinSet::parse(&format!("citrate-pq-test:{}", b64(&pk))).unwrap();
    jws::verify_dual_compact(id, &detached, &pins, classical(true)).unwrap();
    // An SLH-DSA key cannot cosign; a non-RS256 token is refused.
    let (slh, _) = PqSigningKey::from_seed(PqSigAlg::SlhDsaSha2_128s, &[5u8; 48]).unwrap();
    assert!(jws::cosign_compact(id, "k", &slh, &mut rng).is_err());
    let hs = compact_with(&json!({"alg": "HS256", "kid": "r"}), &json!({"sub": "u"}));
    assert!(jws::cosign_compact(&hs, "k", &key, &mut rng).is_err());
}
