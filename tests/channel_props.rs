//! L9-WP19: property tests for the PQ inner channel's pairing secret (proptest).
//!
//! `PairingSecret::from_bytes` takes exactly 32 bytes and refuses all zero; a link whose two sides
//! hold the same secret works, and one where they differ never opens a frame.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use citrate_pqc::channel::{self, ChannelBinding, ClientHandshake, LinkAuth, PairingSecret};
use citrate_pqc::PqcError;
use proptest::prelude::*;
use rand_core::OsRng;

fn bind(local: &[u8], remote: &[u8], s: PairingSecret) -> ChannelBinding {
    ChannelBinding {
        local_id: local.to_vec(),
        remote_id: remote.to_vec(),
        context: b"pairing:props",
        auth: LinkAuth::PairingSecret(s),
    }
}

/// Alice's first frame to Bob, sealed and opened; Ok means Bob read exactly what Alice sent.
fn first_frame(alice: PairingSecret, bob: PairingSecret, msg: &[u8]) -> Result<Vec<u8>, PqcError> {
    let (hs, msg1) = ClientHandshake::start(&mut OsRng)?;
    let (msg2, mut srv) = channel::server_respond(&bind(b"bob", b"alice", bob), &msg1, &mut OsRng)?;
    let mut cli = hs.finish(&bind(b"alice", b"bob", alice), &msg2)?;
    let frame = cli.seal_frame(msg)?;
    Ok(srv.open_frame(&frame)?.to_vec())
}

proptest! {
    /// Any length other than 32 is InvalidLength.
    #[test]
    fn prop_pairing_secret_wrong_length_refused(
        bytes in proptest::collection::vec(any::<u8>(), 0..96).prop_filter("not 32", |b| b.len() != 32),
    ) {
        prop_assert_eq!(PairingSecret::from_bytes(&bytes).err(), Some(PqcError::InvalidLength));
    }

    /// Any 32 bytes are accepted unless every byte is zero.
    #[test]
    fn prop_pairing_secret_32_bytes_accepted_unless_all_zero(b in any::<[u8; 32]>()) {
        let r = PairingSecret::from_bytes(&b);
        if b == [0u8; 32] {
            prop_assert!(matches!(r, Err(PqcError::Policy(_))));
        } else {
            prop_assert!(r.is_ok());
        }
    }
}

proptest! {
    // Each case runs one X-Wing handshake.
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// The same secret on both sides: the first frame opens to the sent bytes. Different secrets
    /// (one bit flipped is enough): it never opens.
    #[test]
    fn prop_pairing_secret_binds_the_link(
        mut s in any::<[u8; 32]>(),
        flip in 0usize..256,
        msg in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        s[0] |= 1; // never all zero, so the flipped copy below is the only way to differ
        let mut other = s;
        other[flip / 8] ^= 1 << (flip % 8);
        prop_assume!(other != [0u8; 32]);
        let same = first_frame(
            PairingSecret::from_bytes(&s).unwrap(),
            PairingSecret::from_bytes(&s).unwrap(),
            &msg,
        );
        prop_assert_eq!(same.unwrap(), msg.clone());
        let diff = first_frame(
            PairingSecret::from_bytes(&s).unwrap(),
            PairingSecret::from_bytes(&other).unwrap(),
            &msg,
        );
        prop_assert!(diff.is_err());
    }
}
