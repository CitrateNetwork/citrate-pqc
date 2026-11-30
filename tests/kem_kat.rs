//! L9-WP03 known-answer tests.
//!
//! Data sources (Rule 7), recorded with upstream commit and SHA-256 in
//! `vectors/SOURCES.md`:
//! - X-Wing: draft-connolly-cfrg-xwing-kem `spec/test-vectors.json`.
//! - ML-KEM-768: NIST ACVP-Server `ML-KEM-keyGen-FIPS203` and
//!   `ML-KEM-encapDecap-FIPS203` internal projections (ML-KEM-768 groups).
//! - ML-KEM-768: C2SP/CCTV strcmp and modulus vectors; Go standard library
//!   `crypto/mlkem` accumulated 10 000-case hash (FIPS 203 final).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::hazmat::mlkem768;
use citrate_pqc::kem::{self, HybridPublicKey, HybridSecretKey, KemCiphertext, SharedSecret};
use citrate_pqc::PqcError;
use common::{field, kv_records, read_vector, unhex, unhex_n, FixedRng};
use serde::Deserialize;
use sha3::digest::{ExtendableOutput, Update, XofReader};

#[derive(Deserialize)]
struct XWingVector {
    seed: String,
    eseed: String,
    ss: String,
    sk: String,
    pk: String,
    ct: String,
}

#[test]
fn xwing_draft_vectors_match() {
    let vectors: Vec<XWingVector> =
        serde_json::from_str(&read_vector("xwing/test-vectors.json")).unwrap();
    assert_eq!(vectors.len(), 3, "the draft ships three vectors");
    for (i, v) in vectors.iter().enumerate() {
        let seed: [u8; 32] = unhex_n(&v.seed);
        let eseed = unhex(&v.eseed);

        // Key generation from the seed, both directly and through the RNG API.
        let (sk, pk) = kem::from_seed(&seed);
        assert_eq!(
            pk.as_bytes().as_slice(),
            unhex(&v.pk).as_slice(),
            "pk vector {i}"
        );
        assert_eq!(
            sk.as_seed_bytes().as_slice(),
            unhex(&v.sk).as_slice(),
            "sk vector {i}"
        );
        let mut rng = FixedRng::new(&seed);
        let (sk2, pk2) = kem::generate(&mut rng);
        assert!(rng.exhausted(), "generate draws exactly the 32-byte seed");
        assert_eq!(pk2, pk);
        assert_eq!(sk2.as_seed_bytes(), sk.as_seed_bytes());
        assert_eq!(sk.public_key(), pk, "public key re-derived from the seed");

        // Encapsulation with the vector's randomness (eseed = m || ek_X).
        let mut rng = FixedRng::new(&eseed);
        let (ct, ss) = kem::encapsulate(&pk, &mut rng).unwrap();
        assert!(
            rng.exhausted(),
            "encapsulate draws exactly the 64-byte eseed"
        );
        assert_eq!(
            ct.as_bytes().as_slice(),
            unhex(&v.ct).as_slice(),
            "ct vector {i}"
        );
        assert_eq!(
            ss.as_bytes().as_slice(),
            unhex(&v.ss).as_slice(),
            "ss vector {i}"
        );

        // Decapsulation from the 32-byte secret key alone.
        let ct_parsed = KemCiphertext::from_bytes(&unhex(&v.ct)).unwrap();
        let sk_parsed = HybridSecretKey::from_bytes(&unhex(&v.sk)).unwrap();
        // The public decapsulation's SharedSecret::as_bytes is checked against the vector.
        let ss2: SharedSecret = kem::decapsulate(&sk_parsed, &ct_parsed).unwrap();
        assert_eq!(
            ss2.as_bytes().as_slice(),
            unhex(&v.ss).as_slice(),
            "decap vector {i}"
        );
        assert_eq!(ss2, ss);

        // The hazmat derandomized entry point agrees with the RNG-driven one.
        let eseed64: [u8; 64] = unhex_n(&v.eseed);
        let (ct3, ss3) = citrate_pqc::hazmat::xwing_encapsulate_derand(&pk, &eseed64).unwrap();
        assert_eq!(ct3, ct);
        assert_eq!(ss3, ss);

        // A public key parsed from bytes is the same key.
        assert_eq!(HybridPublicKey::from_bytes(&unhex(&v.pk)).unwrap(), pk);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcvpFile {
    test_groups: Vec<AcvpGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcvpGroup {
    parameter_set: String,
    #[serde(default)]
    function: Option<String>,
    tests: Vec<AcvpCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcvpCase {
    tc_id: u32,
    #[serde(default)]
    d: Option<String>,
    #[serde(default)]
    z: Option<String>,
    #[serde(default)]
    ek: Option<String>,
    #[serde(default)]
    dk: Option<String>,
    #[serde(default)]
    m: Option<String>,
    #[serde(default)]
    c: Option<String>,
    #[serde(default)]
    k: Option<String>,
    #[serde(default)]
    test_passed: Option<bool>,
}

fn s(o: &Option<String>) -> &str {
    o.as_deref().expect("field present")
}

#[test]
fn mlkem768_acvp_keygen_encap_decap() {
    let keygen: AcvpFile =
        serde_json::from_str(&read_vector("acvp/keyGen-ML-KEM-768.json")).unwrap();
    let encdec: AcvpFile =
        serde_json::from_str(&read_vector("acvp/encapDecap-ML-KEM-768.json")).unwrap();
    let mut counts = [0usize; 5];

    for g in keygen.test_groups.iter().chain(encdec.test_groups.iter()) {
        assert_eq!(g.parameter_set, "ML-KEM-768");
        for t in &g.tests {
            match g.function.as_deref() {
                None => {
                    let (ek, dk) = mlkem768::keygen_internal(&unhex_n(s(&t.d)), &unhex_n(s(&t.z)));
                    assert_eq!(
                        ek.as_slice(),
                        unhex(s(&t.ek)).as_slice(),
                        "keyGen ek tc {}",
                        t.tc_id
                    );
                    assert_eq!(
                        dk.as_slice(),
                        unhex(s(&t.dk)).as_slice(),
                        "keyGen dk tc {}",
                        t.tc_id
                    );
                    counts[0] += 1;
                }
                Some("encapsulation") => {
                    let (c, k) =
                        mlkem768::encaps_internal(&unhex(s(&t.ek)), &unhex_n(s(&t.m))).unwrap();
                    assert_eq!(
                        c.as_slice(),
                        unhex(s(&t.c)).as_slice(),
                        "encap c tc {}",
                        t.tc_id
                    );
                    assert_eq!(
                        k.as_slice(),
                        unhex(s(&t.k)).as_slice(),
                        "encap k tc {}",
                        t.tc_id
                    );
                    counts[1] += 1;
                }
                Some("decapsulation") => {
                    // Includes "modified ciphertext" cases: k is the implicit-rejection key.
                    let k = mlkem768::decaps(&unhex(s(&t.dk)), &unhex(s(&t.c))).unwrap();
                    assert_eq!(
                        k.as_slice(),
                        unhex(s(&t.k)).as_slice(),
                        "decap k tc {}",
                        t.tc_id
                    );
                    counts[2] += 1;
                }
                Some("encapsulationKeyCheck") => {
                    let ek = unhex(s(&t.ek));
                    let want = t.test_passed.expect("testPassed");
                    assert_eq!(
                        mlkem768::check_encapsulation_key(&ek),
                        want,
                        "ek check tc {}",
                        t.tc_id
                    );
                    // The hybrid public key parser applies the same FIPS 203 7.2 check.
                    let mut hybrid = ek.clone();
                    hybrid.extend_from_slice(&[9u8; 32]);
                    let parsed = HybridPublicKey::from_bytes(&hybrid);
                    assert_eq!(parsed.is_ok(), want, "hybrid ek check tc {}", t.tc_id);
                    if !want {
                        assert!(matches!(parsed, Err(PqcError::Policy(_))));
                    }
                    counts[3] += 1;
                }
                Some("decapsulationKeyCheck") => {
                    let dk = unhex(s(&t.dk));
                    let want = t.test_passed.expect("testPassed");
                    assert_eq!(
                        mlkem768::check_decapsulation_key(&dk),
                        want,
                        "dk check tc {}",
                        t.tc_id
                    );
                    counts[4] += 1;
                }
                Some(other) => panic!("unexpected ACVP function {other}"),
            }
        }
    }
    assert_eq!(
        counts,
        [25, 25, 10, 10, 10],
        "every ML-KEM-768 ACVP case ran"
    );
}

/// Accumulated ML-KEM-768 vectors, FIPS 203 final: 10 000 cases drawn from a
/// SHAKE-128("") stream, outputs absorbed into a second SHAKE-128. Procedure and
/// expected value from the Go standard library `crypto/mlkem` `TestAccumulated`
/// (golang/go commit in `vectors/SOURCES.md`). The C2SP/CCTV accumulated hash
/// targets FIPS 203 ipd (key generation without the domain-separation byte) and
/// does not apply to the final standard.
#[test]
fn mlkem768_accumulated_10k() {
    let mut rng = sha3::Shake128::default().finalize_xof();
    let mut acc = sha3::Shake128::default();
    for _ in 0..10_000 {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        rng.read(&mut d);
        rng.read(&mut z);
        let (ek, dk) = mlkem768::keygen_internal(&d, &z);
        acc.update(&ek);
        let mut m = [0u8; 32];
        rng.read(&mut m);
        let (c, k) = mlkem768::encaps_internal(&ek, &m).unwrap();
        acc.update(&c);
        acc.update(k.as_slice());
        let k_dec = mlkem768::decaps(dk.as_slice(), &c).unwrap();
        assert_eq!(k_dec.as_slice(), k.as_slice());
        let mut bad_ct = vec![0u8; 1088];
        rng.read(&mut bad_ct);
        let k_rej = mlkem768::decaps(dk.as_slice(), &bad_ct).unwrap();
        acc.update(k_rej.as_slice());
    }
    let mut out = [0u8; 32];
    acc.finalize_xof().read(&mut out);
    assert_eq!(
        hex::encode(out),
        "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc"
    );
}

/// CCTV strcmp vectors: a decapsulation that compared with `strcmp` would
/// accept a wrong ciphertext; K is the implicit-rejection key.
#[test]
fn mlkem768_cctv_strcmp() {
    let recs = kv_records(&read_vector("cctv/strcmp-ML-KEM-768.txt"));
    assert_eq!(
        recs.len(),
        1,
        "the CCTV ML-KEM-768 strcmp file has one record"
    );
    for r in &recs {
        let k = mlkem768::decaps(&unhex(field(r, "dk")), &unhex(field(r, "c"))).unwrap();
        assert_eq!(k.as_slice(), unhex(field(r, "K")).as_slice());
    }
}

/// CCTV modulus vectors: every coefficient value q..2^12-1 at every position.
/// Each key must fail the FIPS 203 7.2 check, in the component API and in the
/// hybrid public key parser, and encapsulation to it must be refused.
#[test]
fn mlkem768_cctv_modulus_keys_rejected() {
    let text = read_vector("cctv/modulus-ML-KEM-768.txt");
    let mut n = 0usize;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let ek = unhex(line);
        assert_eq!(ek.len(), 1184);
        assert!(!mlkem768::check_encapsulation_key(&ek));
        assert!(mlkem768::encaps_internal(&ek, &[0u8; 32]).is_err());
        let mut hybrid = ek;
        hybrid.extend_from_slice(&[9u8; 32]);
        assert!(matches!(
            HybridPublicKey::from_bytes(&hybrid),
            Err(PqcError::Policy(_))
        ));
        n += 1;
    }
    assert_eq!(n, 780, "every modulus vector ran");
}

#[test]
fn rng_failure_is_an_error_not_a_panic() {
    let (_, pk) = kem::from_seed(&[7u8; 32]);
    let mut rng = common::FailingRng;
    assert_eq!(kem::encapsulate(&pk, &mut rng).err(), Some(PqcError::Rng));
    assert!(matches!(kem::try_generate(&mut rng), Err(PqcError::Rng)));
}
