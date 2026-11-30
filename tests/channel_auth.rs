//! L9-WP16 part 3: the PQ inner channel's required authentication binding.
//!
//! The X-Wing exchange is unauthenticated on its own. Over a link whose outer channel already
//! authenticated both peer ids (libp2p Noise XX with the PeerIds checked), that is enough. Over a
//! link that is not authenticated yet (a pairing TCP connection), a machine in the middle can run
//! one handshake with each side and read everything. `ChannelBinding.auth` is therefore required:
//! the caller states `LinkAuth::OuterChannel` or passes a 32-byte `PairingSecret` that both sides
//! hold from an out-of-band step (the pairing invite). The secret is mixed into every key, so a
//! machine in the middle without it ends up with different keys and the first frame fails.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::channel::{
    self, ChannelBinding, ClientHandshake, LinkAuth, PairingSecret, Session,
};
use citrate_pqc::PqcError;
use rand_core::{OsRng, RngCore};

const CTX: &[u8] = b"pairing:v1";

fn secret() -> PairingSecret {
    let mut s = [0u8; 32];
    OsRng.fill_bytes(&mut s);
    PairingSecret::from_bytes(&s).unwrap()
}

fn bind(local: &[u8], remote: &[u8], auth: LinkAuth) -> ChannelBinding {
    ChannelBinding {
        local_id: local.to_vec(),
        remote_id: remote.to_vec(),
        context: CTX,
        auth,
    }
}

/// One handshake: the dialer binds `dialer`, the listener binds `listener`.
fn handshake(dialer: &ChannelBinding, listener: &ChannelBinding) -> (Session, Session) {
    let (hs, msg1) = ClientHandshake::start(&mut OsRng).unwrap();
    let (msg2, srv) = channel::server_respond(listener, &msg1, &mut OsRng).unwrap();
    let cli = hs.finish(dialer, &msg2).unwrap();
    (cli, srv)
}

/// Alice (dialer) and Bob (listener) pair; Mallory sits on the unauthenticated TCP link, answers
/// Alice as if she were Bob and dials Bob as if she were Alice, then relays. Returns whether
/// Mallory could read Alice's first frame and get her own frame accepted by Bob.
fn mitm(alice_auth: LinkAuth, bob_auth: LinkAuth, mallory_auth: LinkAuth) -> (bool, bool) {
    let (mut alice, mut m_to_alice) = handshake(
        &bind(b"alice", b"bob", alice_auth),
        &bind(b"bob", b"alice", mallory_auth.clone()),
    );
    let (mut m_to_bob, mut bob) = handshake(
        &bind(b"alice", b"bob", mallory_auth),
        &bind(b"bob", b"alice", bob_auth),
    );
    let frame = alice
        .seal_frame(b"pairing request: my machine key")
        .unwrap();
    let read = m_to_alice.open_frame(&frame).is_ok();
    let forged = m_to_bob
        .seal_frame(b"pairing request: mallory's key")
        .unwrap();
    let accepted = bob.open_frame(&forged).is_ok();
    (read, accepted)
}

/// Characterization of the threat: on a link nobody authenticated, `OuterChannel` gives a machine
/// in the middle everything. This is why a pairing link must not use it.
#[test]
fn mitm_wins_when_nothing_authenticates_the_link() {
    let (read, accepted) = mitm(
        LinkAuth::OuterChannel,
        LinkAuth::OuterChannel,
        LinkAuth::OuterChannel,
    );
    assert!(
        read && accepted,
        "documents the attack the binding exists to stop"
    );
}

#[test]
fn mitm_without_the_pairing_secret_fails_both_ways() {
    let s = secret();
    let (read, accepted) = mitm(
        LinkAuth::PairingSecret(s.clone()),
        LinkAuth::PairingSecret(s),
        LinkAuth::PairingSecret(secret()), // Mallory's best guess: some other secret
    );
    assert!(!read, "Mallory cannot open Alice's frame");
    assert!(!accepted, "Bob rejects Mallory's frame");
}

#[test]
fn mitm_claiming_outer_auth_against_paired_peers_fails() {
    let s = secret();
    let (read, accepted) = mitm(
        LinkAuth::PairingSecret(s.clone()),
        LinkAuth::PairingSecret(s),
        LinkAuth::OuterChannel,
    );
    assert!(!read && !accepted);
}

#[test]
fn same_pairing_secret_on_both_sides_works_both_directions() {
    let s = secret();
    let (mut a, mut b) = handshake(
        &bind(b"alice", b"bob", LinkAuth::PairingSecret(s.clone())),
        &bind(b"bob", b"alice", LinkAuth::PairingSecret(s)),
    );
    let f = a.seal_frame(b"hello bob").unwrap();
    assert_eq!(b.open_frame(&f).unwrap().as_slice(), b"hello bob");
    let f = b.seal_frame(b"hello alice").unwrap();
    assert_eq!(a.open_frame(&f).unwrap().as_slice(), b"hello alice");
}

#[test]
fn auth_mode_mismatch_fails() {
    let (mut a, mut b) = handshake(
        &bind(b"alice", b"bob", LinkAuth::PairingSecret(secret())),
        &bind(b"bob", b"alice", LinkAuth::OuterChannel),
    );
    assert!(b.open_frame(&a.seal_frame(b"x").unwrap()).is_err());
}

#[test]
fn pairing_secret_is_exactly_32_nonzero_bytes() {
    for len in [0usize, 6, 16, 31, 33, 64] {
        assert_eq!(
            PairingSecret::from_bytes(&vec![7u8; len]).err(),
            Some(PqcError::InvalidLength),
            "len {len}"
        );
    }
    assert!(matches!(
        PairingSecret::from_bytes(&[0u8; 32]),
        Err(PqcError::Policy(_))
    ));
    assert!(PairingSecret::from_bytes(&[7u8; 32]).is_ok());
}

#[test]
fn debug_never_prints_the_pairing_secret() {
    let s = PairingSecret::from_bytes(&[0xAB; 32]).unwrap();
    let b = bind(b"alice", b"bob", LinkAuth::PairingSecret(s));
    let d = format!("{b:?}");
    assert!(!d.to_lowercase().contains("abab"), "{d}");
    assert!(!d.contains("171, 171"), "{d}");
    assert!(d.contains("PairingSecret"), "{d}");
}
