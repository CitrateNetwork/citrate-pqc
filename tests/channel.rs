//! L9-WP16 PQ inner channel, sans-IO core (lane 3.1 `channel`, P until WP16
//! closes). Runs inside an authenticated classical channel (libp2p Noise,
//! WireGuard, WARP) and adds X-Wing key establishment plus AES-256-GCM framing.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::channel::{
    self, ChannelBinding, ClientHandshake, LinkAuth, Session, FRAME_HEADER_LEN,
    MAX_FRAME_PLAINTEXT, REKEY_INTERVAL,
};
use citrate_pqc::PqcError;
use common::FailingRng;
use rand_core::OsRng;

const CTX: &[u8] = b"group:0b5e55ed";

fn binding(local: &[u8], remote: &[u8], ctx: &'static [u8]) -> ChannelBinding {
    ChannelBinding {
        local_id: local.to_vec(),
        remote_id: remote.to_vec(),
        context: ctx,
        auth: LinkAuth::OuterChannel,
    }
}

/// A full handshake between "alice" (dialer) and "bob" (listener).
fn pair() -> (Session, Session) {
    let (hs, msg1) = ClientHandshake::start(&mut OsRng).unwrap();
    let (msg2, server) =
        channel::server_respond(&binding(b"bob", b"alice", CTX), &msg1, &mut OsRng).unwrap();
    let client = hs.finish(&binding(b"alice", b"bob", CTX), &msg2).unwrap();
    (client, server)
}

#[test]
fn protocol_id_is_frozen() {
    assert_eq!(channel::PROTOCOL, "/citrate/pq-inner/1.0.0");
}

#[test]
fn handshake_and_echo() {
    let (mut c, mut s) = pair();
    for len in [0usize, 1, 100, MAX_FRAME_PLAINTEXT] {
        let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let f = c.seal_frame(&pt).unwrap();
        assert_eq!(f.len(), FRAME_HEADER_LEN + len + 16);
        assert_eq!(
            channel::frame_len(f[..FRAME_HEADER_LEN].try_into().unwrap()).unwrap(),
            len + 16
        );
        assert_eq!(s.open_frame(&f).unwrap().as_slice(), pt.as_slice());
        let back = s.seal_frame(&pt).unwrap();
        assert_eq!(c.open_frame(&back).unwrap().as_slice(), pt.as_slice());
    }
}

#[test]
fn oversized_plaintext_and_frame_lengths_are_refused() {
    let (mut c, _) = pair();
    assert_eq!(
        c.seal_frame(&vec![0u8; MAX_FRAME_PLAINTEXT + 1]).err(),
        Some(PqcError::InvalidLength)
    );
    let too_big = ((MAX_FRAME_PLAINTEXT + 17) as u32).to_be_bytes();
    assert_eq!(
        channel::frame_len(&too_big).err(),
        Some(PqcError::InvalidLength)
    );
    assert_eq!(
        channel::frame_len(&15u32.to_be_bytes()).err(),
        Some(PqcError::InvalidLength)
    );
}

#[test]
fn tamper_any_frame_fails() {
    // One fresh session per byte, so every case is opened by the receiver of
    // the session that sealed it (unpoisoned), and only the flipped bit differs.
    let probe = pair().0.seal_frame(b"gossipsub payload").unwrap().len();
    for i in 0..probe {
        let (mut c, mut s) = pair();
        let mut f = c.seal_frame(b"gossipsub payload").unwrap();
        f[i] ^= 0x01;
        assert!(s.open_frame(&f).is_err(), "byte {i}");
    }
    let (mut c, mut s) = pair();
    let f = c.seal_frame(b"gossipsub payload").unwrap();
    assert_eq!(s.open_frame(&f).unwrap().as_slice(), b"gossipsub payload");
}

#[test]
fn replay_reorder_and_reflection_fail() {
    let (mut c, mut s) = pair();
    let f1 = c.seal_frame(b"one").unwrap();
    let f2 = c.seal_frame(b"two").unwrap();
    // Out of order.
    let (mut c2, mut s2) = pair();
    let g1 = c2.seal_frame(b"one").unwrap();
    let g2 = c2.seal_frame(b"two").unwrap();
    assert_eq!(s2.open_frame(&g2).err(), Some(PqcError::Authentication));
    // The receiver is poisoned after a failure: even the right next frame is refused.
    assert_eq!(
        s2.open_frame(&g1).err(),
        Some(PqcError::Policy("channel closed after a failure"))
    );
    // Replay.
    assert_eq!(s.open_frame(&f1).unwrap().as_slice(), b"one");
    assert_eq!(s.open_frame(&f1).err(), Some(PqcError::Authentication));
    let _ = f2;
    // Reflection: a client frame fed back to the client.
    let (mut c3, _) = pair();
    let h = c3.seal_frame(b"x").unwrap();
    assert_eq!(c3.open_frame(&h).err(), Some(PqcError::Authentication));
}

#[test]
fn binding_mismatch_fails() {
    for (cb, sb) in [
        (
            binding(b"alice", b"bob", CTX),
            binding(b"bob", b"alice", b"group:other"),
        ),
        (
            binding(b"alice", b"bob", CTX),
            binding(b"bob", b"mallory", CTX),
        ),
        (
            binding(b"alice", b"carol", CTX),
            binding(b"bob", b"alice", CTX),
        ),
    ] {
        let (hs, msg1) = ClientHandshake::start(&mut OsRng).unwrap();
        let (msg2, mut s) = channel::server_respond(&sb, &msg1, &mut OsRng).unwrap();
        let mut c = hs.finish(&cb, &msg2).unwrap();
        let f = c.seal_frame(b"hello").unwrap();
        assert_eq!(s.open_frame(&f).err(), Some(PqcError::Authentication));
    }
}

#[test]
fn ids_are_order_independent_but_not_ambiguous() {
    // Both sides see the same unordered pair, so they agree.
    let (mut c, mut s) = pair();
    assert!(s.open_frame(&c.seal_frame(b"ok").unwrap()).is_ok());
    // Length-prefixed ids: ("ab","c") is not ("a","bc").
    let (hs, msg1) = ClientHandshake::start(&mut OsRng).unwrap();
    let (msg2, mut s) =
        channel::server_respond(&binding(b"c", b"ab", CTX), &msg1, &mut OsRng).unwrap();
    let mut c = hs.finish(&binding(b"a", b"bc", CTX), &msg2).unwrap();
    assert_eq!(
        s.open_frame(&c.seal_frame(b"x").unwrap()).err(),
        Some(PqcError::Authentication)
    );
}

#[test]
fn handshake_messages_are_checked() {
    let (_, msg1) = ClientHandshake::start(&mut OsRng).unwrap();
    let sb = binding(b"bob", b"alice", CTX);
    for len in [0usize, 5, msg1.len() - 1, msg1.len() + 1] {
        let mut m = msg1.clone();
        m.resize(len, 0);
        assert!(
            channel::server_respond(&sb, &m, &mut OsRng).is_err(),
            "msg1 len {len}"
        );
    }
    let mut wrong_type = msg1.clone();
    wrong_type[4] = 0x02;
    assert!(channel::server_respond(&sb, &wrong_type, &mut OsRng).is_err());
    let (hs, msg1) = ClientHandshake::start(&mut OsRng).unwrap();
    let (msg2, _) = channel::server_respond(&sb, &msg1, &mut OsRng).unwrap();
    let mut short = msg2.clone();
    short.pop();
    assert!(hs.finish(&binding(b"alice", b"bob", CTX), &short).is_err());
}

#[test]
fn tampered_handshake_gives_no_working_session() {
    let (hs, msg1) = ClientHandshake::start(&mut OsRng).unwrap();
    let (mut msg2, mut s) =
        channel::server_respond(&binding(b"bob", b"alice", CTX), &msg1, &mut OsRng).unwrap();
    let last = msg2.len() - 1;
    msg2[last] ^= 1; // in the X-Wing ciphertext: implicit rejection, different key
    let mut c = hs.finish(&binding(b"alice", b"bob", CTX), &msg2).unwrap();
    assert_eq!(
        s.open_frame(&c.seal_frame(b"x").unwrap()).err(),
        Some(PqcError::Authentication)
    );
}

#[test]
fn rekey_boundary() {
    let (mut c, mut s) = pair();
    let mut kept = None;
    for i in 0..(REKEY_INTERVAL + 3) {
        let f = c.seal_frame(&i.to_be_bytes()).unwrap();
        if i == REKEY_INTERVAL - 1 {
            kept = Some(f.clone());
        }
        assert_eq!(s.open_frame(&f).unwrap().as_slice(), &i.to_be_bytes());
    }
    assert_eq!(c.send_epoch(), 1);
    assert_eq!(s.recv_epoch(), 1);
    // The last epoch-0 frame does not open in epoch 1.
    assert_eq!(
        s.open_frame(&kept.unwrap()).err(),
        Some(PqcError::Authentication)
    );
}

#[test]
fn rng_failure_is_an_error() {
    assert!(matches!(
        ClientHandshake::start(&mut FailingRng),
        Err(PqcError::Rng)
    ));
    let (_, msg1) = ClientHandshake::start(&mut OsRng).unwrap();
    assert!(matches!(
        channel::server_respond(&binding(b"bob", b"alice", CTX), &msg1, &mut FailingRng),
        Err(PqcError::Rng)
    ));
}

#[test]
fn empty_ids_or_context_are_refused() {
    let (_, msg1) = ClientHandshake::start(&mut OsRng).unwrap();
    for b in [
        binding(b"", b"alice", CTX),
        binding(b"bob", b"", CTX),
        binding(b"bob", b"alice", b""),
    ] {
        assert!(matches!(
            channel::server_respond(&b, &msg1, &mut OsRng),
            Err(PqcError::Policy(_))
        ));
    }
}
