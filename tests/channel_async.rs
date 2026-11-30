//! L9-WP16 part 2: async `client` / `server` and `PqStream` over futures-io
//! (lane 3.1 `channel`, provisional).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod pipe;

use citrate_pqc::channel::{self, ChannelBinding, LinkAuth, MAX_FRAME_PLAINTEXT};
use futures::executor::block_on;
use futures::io::{AsyncReadExt, AsyncWriteExt};

const CTX: &[u8] = b"group:0b5e55ed";

fn b(local: &[u8], remote: &[u8]) -> ChannelBinding {
    ChannelBinding {
        local_id: local.to_vec(),
        remote_id: remote.to_vec(),
        context: CTX,
        auth: LinkAuth::OuterChannel,
    }
}

#[test]
fn handshake_and_echo_over_a_stream() {
    let (a, z) = pipe::duplex();
    let wire = a.sent.clone();
    block_on(async {
        let (bc, bs) = (b(b"alice", b"bob"), b(b"bob", b"alice"));
        let (c, s) = futures::join!(channel::client(a, &bc), channel::server(z, &bs));
        let (mut c, mut s) = (c.unwrap(), s.unwrap());
        // Larger than one frame, so the writer splits and the reader joins.
        let msg: Vec<u8> = (0..(MAX_FRAME_PLAINTEXT * 2 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let w = async {
            c.write_all(&msg).await.unwrap();
            c.flush().await.unwrap();
            c.close().await.unwrap();
        };
        let r = async {
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            got
        };
        let ((), got) = futures::join!(w, r);
        assert_eq!(got, msg);
    });
    // The wire never carried the plaintext (any 64-byte window of it).
    let sent = wire.lock().unwrap().clone();
    let probe: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();
    assert!(
        !sent.windows(64).any(|w| w == probe.as_slice()),
        "plaintext on the wire"
    );
}

#[test]
fn binding_mismatch_is_an_error_on_first_read() {
    let (a, z) = pipe::duplex();
    block_on(async {
        let (bc, bs) = (b(b"alice", b"bob"), b(b"bob", b"mallory"));
        let (c, s) = futures::join!(channel::client(a, &bc), channel::server(z, &bs));
        let (mut c, mut s) = (c.unwrap(), s.unwrap());
        c.write_all(b"hello").await.unwrap();
        c.flush().await.unwrap();
        let mut buf = [0u8; 5];
        let e = s.read_exact(&mut buf).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    });
}

#[test]
fn eof_at_a_frame_boundary_is_clean_and_a_truncated_handshake_fails() {
    let (a, z) = pipe::duplex();
    block_on(async {
        let (bc, bs) = (b(b"alice", b"bob"), b(b"bob", b"alice"));
        let (c, s) = futures::join!(channel::client(a, &bc), channel::server(z, &bs));
        let (mut c, mut s) = (c.unwrap(), s.unwrap());
        c.close().await.unwrap();
        let mut got = Vec::new();
        assert_eq!(s.read_to_end(&mut got).await.unwrap(), 0);
    });
    // A truncated handshake fails cleanly.
    let (mut a, z) = pipe::duplex();
    block_on(async {
        a.write_all(b"CPQ1\x01short").await.unwrap();
        a.close().await.unwrap();
        assert!(channel::server(z, &b(b"bob", b"alice")).await.is_err());
    });
}
