//! L9-WP19 (assurance ratchet): named properties for the public functions that were covered only
//! through other values (rows in `ci/coverage-exceptions.toml`, "Part 2 adds a named round-trip
//! property"). Each property asserts behaviour, not only that the name appears.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::channel::{
    self, server_respond, ChannelBinding, ClientHandshake, LinkAuth, Session, FRAME_HEADER_LEN,
    MAX_FRAME_PLAINTEXT,
};
use citrate_pqc::envelope::{self, Domain};
use citrate_pqc::kem::{self, HybridPublicKey, HybridSecretKey, SharedSecret};
use citrate_pqc::sig::{PqSigAlg, PqSigningKey};
use citrate_pqc::sym::{self, SymKey};
use citrate_pqc::PqcError;
use proptest::prelude::*;
use rand_core::OsRng;

const DOMAIN: Domain = Domain {
    magic: *b"PROPTEST",
    hkdf_info: b"citrate-pqc named properties v1",
};

fn binding(local: &[u8], remote: &[u8]) -> ChannelBinding {
    ChannelBinding {
        local_id: local.to_vec(),
        remote_id: remote.to_vec(),
        context: b"named-props",
        auth: LinkAuth::OuterChannel,
    }
}

/// A connected (dialer, listener) pair through the sans-IO handshake.
fn pair() -> (Session, Session) {
    let (client, msg1) = ClientHandshake::start(&mut OsRng).unwrap();
    let (msg2, listener) = server_respond(&binding(b"bob", b"alice"), &msg1, &mut OsRng).unwrap();
    let dialer = client.finish(&binding(b"alice", b"bob"), &msg2).unwrap();
    (dialer, listener)
}

fn shared(ss: &SharedSecret) -> [u8; 32] {
    *ss.as_bytes()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 16, ..ProptestConfig::default() })]

    /// HybridSecretKey / HybridPublicKey round-trip through their byte forms, and a key loaded
    /// back decapsulates what was encapsulated to the original public key.
    #[test]
    fn prop_kem_keys_round_trip_and_decapsulate(seed in any::<[u8; 32]>()) {
        let (sk, pk) = kem::from_seed(&seed);
        let sk2 = HybridSecretKey::from_bytes(sk.as_seed_bytes()).unwrap();
        let pk2 = HybridPublicKey::from_bytes(pk.as_bytes()).unwrap();
        prop_assert_eq!(pk2.as_bytes(), pk.as_bytes());
        let pk_from_sk = sk2.public_key();
        prop_assert_eq!(pk_from_sk.as_bytes(), pk.as_bytes());
        let (ct, ss) = kem::encapsulate(&pk2, &mut OsRng).unwrap();
        prop_assert_eq!(shared(&kem::decapsulate(&sk2, &ct).unwrap()), shared(&ss));
        // A different seed's key does not recover the same secret.
        let mut other = seed;
        other[0] ^= 1;
        let (sk3, _) = kem::from_seed(&other);
        prop_assert_ne!(shared(&kem::decapsulate(&sk3, &ct).unwrap()), shared(&ss));
    }

    /// The byte forms refuse any other length.
    #[test]
    fn prop_kem_byte_forms_refuse_wrong_lengths(len in 0usize..1300) {
        prop_assume!(len != 32 && len != 1216);
        let b = vec![7u8; len];
        prop_assert!(HybridSecretKey::from_bytes(&b).is_err());
        prop_assert!(HybridPublicKey::from_bytes(&b).is_err());
    }

    /// SymKey: generated keys differ, and a key round-tripped through as_bytes opens what the
    /// original sealed (and nothing sealed under another key).
    #[test]
    fn prop_symkey_generate_and_round_trip(pt in proptest::collection::vec(any::<u8>(), 0..256),
                                           aad in proptest::collection::vec(any::<u8>(), 0..32)) {
        let k = SymKey::generate(&mut OsRng).unwrap();
        let k2 = SymKey::from_bytes(k.as_bytes()).unwrap();
        let other = SymKey::generate(&mut OsRng).unwrap();
        prop_assert_ne!(k.as_bytes(), other.as_bytes());
        let ct = sym::seal_value(&k, &aad, &pt).unwrap();
        let opened = sym::open_value(&k2, &aad, &ct).unwrap();
        prop_assert_eq!(opened.as_slice(), pt.as_slice());
        prop_assert!(sym::open_value(&other, &aad, &ct).is_err());
    }

    /// envelope::rewrap moves an object to a new key: the new key opens the same plaintext,
    /// the old key no longer does, and a wrong aad or a damaged object is refused.
    #[test]
    fn prop_envelope_rewrap_moves_to_the_new_key(pt in proptest::collection::vec(any::<u8>(), 0..256),
                                                 aad in proptest::collection::vec(any::<u8>(), 0..16),
                                                 flip in any::<usize>()) {
        let (old_sk, old_pk) = kem::generate(&mut OsRng);
        let (new_sk, new_pk) = kem::generate(&mut OsRng);
        let ct = envelope::seal(&old_pk, &DOMAIN, &aad, &pt).unwrap();
        let moved = envelope::rewrap(&old_sk, &new_pk, &DOMAIN, &aad, &ct).unwrap();
        let opened = envelope::open(&new_sk, &DOMAIN, &aad, &moved).unwrap();
        prop_assert_eq!(opened.as_slice(), pt.as_slice());
        prop_assert!(envelope::open(&old_sk, &DOMAIN, &aad, &moved).is_err());
        let mut wrong_aad = aad.clone();
        wrong_aad.push(1);
        prop_assert!(envelope::rewrap(&old_sk, &new_pk, &DOMAIN, &wrong_aad, &ct).is_err());
        let mut damaged = ct.clone();
        let i = flip % damaged.len();
        damaged[i] ^= 0x01;
        prop_assert!(envelope::rewrap(&old_sk, &new_pk, &DOMAIN, &aad, &damaged).is_err());
    }

    /// channel::frame_len accepts exactly TAG_LEN..=MAX_FRAME_PLAINTEXT+TAG_LEN.
    #[test]
    fn prop_frame_len_bounds(n in any::<u32>()) {
        let header: [u8; FRAME_HEADER_LEN] = n.to_be_bytes();
        let ok = (16..=MAX_FRAME_PLAINTEXT + 16).contains(&(n as usize));
        match channel::frame_len(&header) {
            Ok(len) => { prop_assert!(ok); prop_assert_eq!(len, n as usize); }
            Err(e) => { prop_assert!(!ok); prop_assert_eq!(e, PqcError::InvalidLength); }
        }
    }

    /// Session::seal_frame / open_frame carry every message in order both ways; a frame that
    /// is replayed, reordered or altered is refused; the epochs agree on both ends.
    #[test]
    fn prop_session_frames_round_trip_in_order(msgs in proptest::collection::vec(
        proptest::collection::vec(any::<u8>(), 0..512), 1..8), flip in any::<usize>()) {
        let (mut dialer, mut listener) = pair();
        let mut sent = Vec::new();
        for m in &msgs {
            let f = dialer.seal_frame(m).unwrap();
            sent.push(f.clone());
            let got = listener.open_frame(&f).unwrap();
            prop_assert_eq!(got.as_slice(), m.as_slice());
            let back = listener.seal_frame(m).unwrap();
            let got_back = dialer.open_frame(&back).unwrap();
            prop_assert_eq!(got_back.as_slice(), m.as_slice());
        }
        prop_assert_eq!(dialer.send_epoch(), listener.recv_epoch());
        prop_assert_eq!(listener.send_epoch(), dialer.recv_epoch());
        // Replaying an earlier frame is refused (counters only move forward).
        prop_assert!(listener.open_frame(&sent[0]).is_err());
        // An altered fresh frame is refused.
        let mut f = dialer.seal_frame(b"after").unwrap();
        let i = FRAME_HEADER_LEN + flip % (f.len() - FRAME_HEADER_LEN);
        f[i] ^= 0x01;
        prop_assert!(listener.open_frame(&f).is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4, ..ProptestConfig::default() })]

    /// PqSigAlg::public_key_len / signature_len are the lengths the backends produce.
    #[test]
    fn prop_sig_alg_lengths_match_real_keys_and_signatures(slh in any::<bool>(),
                                                           msg in proptest::collection::vec(any::<u8>(), 1..64)) {
        let alg = if slh { PqSigAlg::SlhDsaSha2_128s } else { PqSigAlg::MlDsa65 };
        let (key, pk) = PqSigningKey::generate(alg, &mut OsRng).unwrap();
        prop_assert_eq!(pk.len(), alg.public_key_len());
        let d = citrate_pqc::sig::sign_dual(&[3u8; 32], &key, &msg, &mut OsRng).unwrap();
        prop_assert_eq!(d.pq.len(), alg.signature_len());
    }
}
