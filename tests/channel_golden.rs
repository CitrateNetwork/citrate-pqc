//! L9-WP16 part 4: known-answer transcript for the PQ inner channel, both auth modes.
//!
//! `golden/channel-v1.json` was written once by `channel_golden::write_channel_golden` (ignored)
//! from fixed randomness, and is only ever checked here: the same randomness must reproduce
//! msg1 and msg2 (by SHA-256), the same first frame in each direction byte for byte, and each
//! side must open the other's frame. A change to the handshake, the key schedule (including the
//! pairing-secret schedule), the nonce or the AAD fails this test. Self-generated: it freezes our
//! own format; the X-Wing, HKDF and AES-GCM primitives are checked against upstream vectors
//! elsewhere (`kem_kat.rs`, `wycheproof_hkdf.rs`, `wycheproof_aesgcm.rs`).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::channel::{
    self, ChannelBinding, ClientHandshake, LinkAuth, PairingSecret, Session,
};
use common::{read_golden, unhex, FixedRng};
use sha2::{Digest, Sha256};

const CTX: &[u8] = b"golden:channel-v1";
const KEYGEN_RAND: [u8; 32] = [0x11; 32];
const ENCAP_RAND: [u8; 64] = [0x22; 64];
const PSK: [u8; 32] = [0x33; 32];
const TO_LISTENER: &[u8] = b"dialer to listener, frame 0";
const TO_DIALER: &[u8] = b"listener to dialer, frame 0";

fn bindings(psk: bool) -> (ChannelBinding, ChannelBinding) {
    let auth = || {
        if psk {
            LinkAuth::PairingSecret(PairingSecret::from_bytes(&PSK).unwrap())
        } else {
            LinkAuth::OuterChannel
        }
    };
    (
        ChannelBinding {
            local_id: b"alice".to_vec(),
            remote_id: b"bob".to_vec(),
            context: CTX,
            auth: auth(),
        },
        ChannelBinding {
            local_id: b"bob".to_vec(),
            remote_id: b"alice".to_vec(),
            context: CTX,
            auth: auth(),
        },
    )
}

/// (sha256(msg1), sha256(msg2), frame dialer->listener, frame listener->dialer), checking that
/// each side opens the other's frame on the way.
fn run(psk: bool) -> ([u8; 32], [u8; 32], Vec<u8>, Vec<u8>) {
    let (bd, bl) = bindings(psk);
    let mut r1 = FixedRng::new(&KEYGEN_RAND);
    let (hs, msg1) = ClientHandshake::start(&mut r1).unwrap();
    assert!(r1.exhausted());
    let mut r2 = FixedRng::new(&ENCAP_RAND);
    let (msg2, mut listener): (Vec<u8>, Session) =
        channel::server_respond(&bl, &msg1, &mut r2).unwrap();
    assert!(r2.exhausted());
    let mut dialer: Session = hs.finish(&bd, &msg2).unwrap();
    let f1 = dialer.seal_frame(TO_LISTENER).unwrap();
    assert_eq!(listener.open_frame(&f1).unwrap().as_slice(), TO_LISTENER);
    let f2 = listener.seal_frame(TO_DIALER).unwrap();
    assert_eq!(dialer.open_frame(&f2).unwrap().as_slice(), TO_DIALER);
    // One frame each way stays in key epoch 0 on both Session ends (rekey is every 2^20 frames).
    assert_eq!(
        (
            dialer.send_epoch(),
            dialer.recv_epoch(),
            listener.send_epoch(),
            listener.recv_epoch()
        ),
        (0, 0, 0, 0)
    );
    let hdr: [u8; channel::FRAME_HEADER_LEN] = f1[..channel::FRAME_HEADER_LEN].try_into().unwrap();
    assert_eq!(
        channel::frame_len(&hdr).unwrap(),
        f1.len() - channel::FRAME_HEADER_LEN
    );
    (
        Sha256::digest(&msg1).into(),
        Sha256::digest(&msg2).into(),
        f1,
        f2,
    )
}

#[test]
fn golden_channel_v1_transcripts_reproduce() {
    let g: serde_json::Value = serde_json::from_str(&read_golden("channel-v1.json")).unwrap();
    for (mode, psk) in [("outer_channel", false), ("pairing_secret", true)] {
        let c = &g[mode];
        let (h1, h2, f1, f2) = run(psk);
        let s = |k: &str| unhex(c[k].as_str().unwrap());
        assert_eq!(h1.to_vec(), s("msg1_sha256"), "{mode} msg1");
        assert_eq!(h2.to_vec(), s("msg2_sha256"), "{mode} msg2");
        assert_eq!(f1, s("frame_to_listener"), "{mode} frame to listener");
        assert_eq!(f2, s("frame_to_dialer"), "{mode} frame to dialer");
    }
    // The handshake messages do not depend on the auth mode; the keys do.
    assert_eq!(
        g["outer_channel"]["msg1_sha256"],
        g["pairing_secret"]["msg1_sha256"]
    );
    assert_eq!(
        g["outer_channel"]["msg2_sha256"],
        g["pairing_secret"]["msg2_sha256"]
    );
    assert_ne!(
        g["outer_channel"]["frame_to_listener"],
        g["pairing_secret"]["frame_to_listener"]
    );
}

#[test]
#[ignore = "writes the frozen golden file; run once by hand"]
fn write_channel_golden() {
    assert_eq!(
        std::env::var("CITRATE_PQC_WRITE_GOLDEN").as_deref(),
        Ok("1"),
        "refusing to overwrite goldens without CITRATE_PQC_WRITE_GOLDEN=1"
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("golden/channel-v1.json");
    assert!(
        !path.exists(),
        "golden/channel-v1.json is frozen; never regenerate it"
    );
    let mut v = serde_json::json!({
        "format": "citrate-pqc pq-inner channel v1 (/citrate/pq-inner/1.0.0)",
        "note": "known-answer transcript written once from fixed randomness by tests/channel_golden.rs; never regenerate",
        "keygen_rand": hex::encode(KEYGEN_RAND),
        "encap_rand": hex::encode(ENCAP_RAND),
        "pairing_secret": hex::encode(PSK),
        "context": hex::encode(CTX),
        "ids": ["alice (dialer)", "bob (listener)"],
    });
    for (mode, psk) in [("outer_channel", false), ("pairing_secret", true)] {
        let (h1, h2, f1, f2) = run(psk);
        v[mode] = serde_json::json!({
            "msg1_sha256": hex::encode(h1),
            "msg2_sha256": hex::encode(h2),
            "frame_to_listener": hex::encode(f1),
            "frame_to_dialer": hex::encode(f2),
        });
    }
    let mut s = serde_json::to_string_pretty(&v).unwrap();
    s.push('\n');
    std::fs::write(&path, s).unwrap();
}
