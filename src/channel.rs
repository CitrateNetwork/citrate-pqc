//! PQ inner channel `/citrate/pq-inner/1.0.0` (profile P-LINK, lane 3.1
//! `channel`, provisional until L9-WP16 closes): sans-IO core.
//!
//! Runs inside a classical channel (libp2p Noise XX, WireGuard, WARP) and adds
//! harvest-now-decrypt-later protection with an ephemeral X-Wing exchange. The
//! exchange itself is unauthenticated, so every [`ChannelBinding`] states how
//! the peers are authenticated ([`LinkAuth`], required): by the outer channel,
//! or by a 32-byte pairing secret from an out-of-band step, mixed into the keys
//! (`ikm = ss || secret`, info gains `" psk"` after the label):
//!
//! ```text
//! dialer   -> listener  msg1 = "CPQ1" | 0x01 | X-Wing public key (1216)       ephemeral
//! listener -> dialer    msg2 = "CPQ1" | 0x02 | X-Wing ciphertext (1120)
//! T     = SHA-256("citrate pq-inner v1 transcript" || msg1 || msg2)
//! k_dir = HKDF-SHA-256(salt = T, ikm = ss,
//!                      info = "citrate pq-inner v1" || lp(min id) || lp(max id) || lp(context) || dir)
//! frame = len (u32 BE, ciphertext + tag) | AES-256-GCM(k_dir, nonce = 0^32 || counter_be64,
//!                                                       aad = dir || epoch_be32 || len, plaintext)
//! rekey: every REKEY_INTERVAL frames per direction,
//!        k_dir' = HKDF-SHA-256(salt = "", ikm = k_dir, info = "citrate pq-inner v1 rekey" || dir)
//! ```
//!
//! `lp(x)` is a 4-byte big-endian length then `x`. The two peer ids are sorted
//! so both sides derive the same keys, and the binding (both ids and the
//! context, e.g. the group id) is folded into every key: a peer that binds
//! other ids or another context ends up with different keys and its first
//! frame fails. There is no separate confirmation message; the first frame in
//! each direction is the key confirmation. Frames are ordered: the receiver
//! counts, so a dropped, replayed, reordered or reflected frame fails, and any
//! failure closes the receiving side for good.

use core::fmt;

use rand_core::CryptoRngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{self, KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::kem::{
    self, HybridPublicKey, HybridSecretKey, KemCiphertext, CIPHERTEXT_LEN, PUBLIC_KEY_LEN,
};
use crate::PqcError;

#[cfg(feature = "async")]
#[path = "channel_async.rs"]
mod stream;
#[cfg(feature = "async")]
pub use stream::{client, server, PqStream};

/// The libp2p protocol id (frozen).
pub const PROTOCOL: &str = "/citrate/pq-inner/1.0.0";
/// Length of the frame header (the big-endian length of ciphertext + tag).
pub const FRAME_HEADER_LEN: usize = 4;
/// The largest plaintext one frame carries.
pub const MAX_FRAME_PLAINTEXT: usize = 64 * 1024;
/// Frames per direction before the key is ratcheted forward.
pub const REKEY_INTERVAL: u64 = 1 << 20;

const MAGIC: [u8; 4] = *b"CPQ1";
const MSG1: u8 = 0x01;
const MSG2: u8 = 0x02;
pub(crate) const MSG1_LEN: usize = 5 + PUBLIC_KEY_LEN;
pub(crate) const MSG2_LEN: usize = 5 + CIPHERTEXT_LEN;
const LABEL: &[u8] = b"citrate pq-inner v1";
/// Follows `LABEL` in the info of a pairing-secret key (never a length prefix's
/// first byte, so the two schedules cannot collide).
const PSK_LABEL: &[u8] = b" psk";
const DIR_TO_LISTENER: u8 = 0x01;
const DIR_TO_DIALER: u8 = 0x02;
const CLOSED: &str = "channel closed after a failure";
const EXHAUSTED: &str = "pq-inner channel exhausted; reconnect";

/// How the two peers of a link are authenticated. Required in every
/// [`ChannelBinding`]: there is no default, so a caller always states it.
///
/// The X-Wing exchange alone is unauthenticated. Over a link nobody has
/// authenticated yet (a pairing connection), [`LinkAuth::OuterChannel`] lets a
/// machine in the middle run one handshake with each side and read everything.
#[derive(Clone)]
pub enum LinkAuth {
    /// The outer channel authenticated both `local_id` and `remote_id` (libp2p
    /// Noise XX with the PeerIds checked, a WireGuard peer key). Nothing extra is
    /// mixed into the keys; the v1 key schedule is unchanged.
    OuterChannel,
    /// A 32-byte secret both sides hold from an out-of-band step (the pairing
    /// invite's QR code or link), mixed into every key. A machine in the middle
    /// without it derives other keys, so the first frame fails both ways.
    PairingSecret(PairingSecret),
}

impl fmt::Debug for LinkAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkAuth::OuterChannel => f.write_str("OuterChannel"),
            LinkAuth::PairingSecret(_) => f.write_str("PairingSecret(<redacted>)"),
        }
    }
}

/// A 32-byte pairing secret (wiped on drop, never printed).
///
/// Exactly 32 bytes from a CSPRNG, carried out of band. Never a short code: a
/// six-digit code here would fall to an offline search of 10^6 guesses against
/// one intercepted frame. A short code needs a PAKE, which this crate does not
/// provide.
#[derive(Clone)]
pub struct PairingSecret(Zeroizing<[u8; 32]>);

impl PairingSecret {
    /// Takes exactly 32 bytes; an all-zero value is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let b: [u8; 32] = bytes.try_into().map_err(|_| PqcError::InvalidLength)?;
        let b = Zeroizing::new(b);
        if bool::from(b.as_slice().ct_eq(&[0u8; 32][..])) {
            return Err(PqcError::Policy("pairing secret must not be all zero"));
        }
        Ok(PairingSecret(b))
    }
}

/// What both sides bind into the keys. `local_id` and `remote_id` are the two
/// peers' ids (as the outer channel authenticated them, or as the pairing
/// invite names them); `context` names the link (for a cluster, its group id);
/// `auth` says how the peers are authenticated. None of the ids may be empty.
#[derive(Clone)]
pub struct ChannelBinding {
    /// This side's id.
    pub local_id: Vec<u8>,
    /// The other side's id.
    pub remote_id: Vec<u8>,
    /// The link context, for example a cluster group id.
    pub context: &'static [u8],
    /// How the peers are authenticated (required).
    pub auth: LinkAuth,
}

impl fmt::Debug for ChannelBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelBinding")
            .field("local_id", &self.local_id)
            .field("remote_id", &self.remote_id)
            .field("context", &self.context)
            .field("auth", &self.auth)
            .finish()
    }
}

impl ChannelBinding {
    fn check(&self) -> Result<(), PqcError> {
        if self.local_id.is_empty() || self.remote_id.is_empty() || self.context.is_empty() {
            return Err(PqcError::Policy(
                "pq-inner binding ids and context must not be empty",
            ));
        }
        Ok(())
    }
}

/// The dialer's half-finished handshake: its ephemeral key and first message.
pub struct ClientHandshake {
    sk: HybridSecretKey,
    msg1: Vec<u8>,
}

impl fmt::Debug for ClientHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientHandshake(<redacted>)")
    }
}

impl ClientHandshake {
    /// Starts a handshake: returns the state and `msg1` to send.
    pub fn start(rng: &mut impl CryptoRngCore) -> Result<(Self, Vec<u8>), PqcError> {
        let (sk, pk) = kem::try_generate(rng)?;
        let mut msg1 = Vec::with_capacity(MSG1_LEN);
        msg1.extend_from_slice(&MAGIC);
        msg1.push(MSG1);
        msg1.extend_from_slice(pk.as_bytes());
        Ok((
            ClientHandshake {
                sk,
                msg1: msg1.clone(),
            },
            msg1,
        ))
    }

    /// Finishes with the listener's `msg2`. The ephemeral key is dropped (and
    /// wiped) here, whatever the outcome.
    pub fn finish(self, binding: &ChannelBinding, msg2: &[u8]) -> Result<Session, PqcError> {
        binding.check()?;
        let ct = parse(msg2, MSG2, MSG2_LEN)?;
        let ss = kem::decapsulate(&self.sk, &KemCiphertext::from_bytes(ct)?)?;
        let t = transcript(&self.msg1, msg2);
        Session::new(binding, ss.as_bytes(), &t, DIR_TO_LISTENER, DIR_TO_DIALER)
    }
}

/// The listener's side: answers `msg1`, returns `msg2` to send and the session.
pub fn server_respond(
    binding: &ChannelBinding,
    msg1: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<(Vec<u8>, Session), PqcError> {
    binding.check()?;
    let pk = HybridPublicKey::from_bytes(parse(msg1, MSG1, MSG1_LEN)?)?;
    let (ct, ss) = kem::encapsulate(&pk, rng)?;
    let mut msg2 = Vec::with_capacity(MSG2_LEN);
    msg2.extend_from_slice(&MAGIC);
    msg2.push(MSG2);
    msg2.extend_from_slice(ct.as_bytes());
    let t = transcript(msg1, &msg2);
    let session = Session::new(binding, ss.as_bytes(), &t, DIR_TO_DIALER, DIR_TO_LISTENER)?;
    Ok((msg2, session))
}

fn parse(msg: &[u8], kind: u8, len: usize) -> Result<&[u8], PqcError> {
    if msg.len() != len {
        return Err(PqcError::InvalidLength);
    }
    if msg[..4] != MAGIC || msg[4] != kind {
        return Err(PqcError::UnsupportedVersion(msg[4]));
    }
    Ok(&msg[5..])
}

fn transcript(msg1: &[u8], msg2: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"citrate pq-inner v1 transcript");
    h.update(msg1);
    h.update(msg2);
    h.finalize().into()
}

fn lp(x: &[u8]) -> Result<[u8; 4], PqcError> {
    u32::try_from(x.len())
        .map(u32::to_be_bytes)
        .map_err(|_| PqcError::InvalidLength)
}

/// One direction's key, epoch and frame counter.
struct Dir {
    key: Zeroizing<[u8; KEY_LEN]>,
    label: u8,
    epoch: u32,
    counter: u64,
}

impl Dir {
    fn derive(
        binding: &ChannelBinding,
        ss: &[u8; 32],
        t: &[u8; 32],
        label: u8,
    ) -> Result<Self, PqcError> {
        let (a, b) = if binding.local_id <= binding.remote_id {
            (&binding.local_id, &binding.remote_id)
        } else {
            (&binding.remote_id, &binding.local_id)
        };
        let (la, lb, lc) = (lp(a)?, lp(b)?, lp(binding.context)?);
        let key = match &binding.auth {
            LinkAuth::OuterChannel => aead::hkdf32(
                t,
                ss,
                &[LABEL, &la, a, &lb, b, &lc, binding.context, &[label]],
            )?,
            LinkAuth::PairingSecret(psk) => {
                let mut ikm = Zeroizing::new([0u8; 64]);
                ikm[..32].copy_from_slice(ss);
                ikm[32..].copy_from_slice(psk.0.as_ref());
                aead::hkdf32(
                    t,
                    ikm.as_ref(),
                    &[
                        LABEL,
                        PSK_LABEL,
                        &la,
                        a,
                        &lb,
                        b,
                        &lc,
                        binding.context,
                        &[label],
                    ],
                )?
            }
        };
        Ok(Dir {
            key,
            label,
            epoch: 0,
            counter: 0,
        })
    }

    fn nonce(&self) -> [u8; NONCE_LEN] {
        let mut n = [0u8; NONCE_LEN];
        n[4..].copy_from_slice(&self.counter.to_be_bytes());
        n
    }

    fn aad(&self, header: &[u8; FRAME_HEADER_LEN]) -> [u8; 1 + 4 + FRAME_HEADER_LEN] {
        let mut a = [0u8; 1 + 4 + FRAME_HEADER_LEN];
        a[0] = self.label;
        a[1..5].copy_from_slice(&self.epoch.to_be_bytes());
        a[5..].copy_from_slice(header);
        a
    }

    /// Moves to the next frame, ratcheting the key at the epoch boundary.
    fn advance(&mut self) -> Result<(), PqcError> {
        self.counter += 1;
        if self.counter == REKEY_INTERVAL {
            let epoch = self
                .epoch
                .checked_add(1)
                .ok_or(PqcError::Policy(EXHAUSTED))?;
            let next = aead::hkdf32(b"", self.key.as_ref(), &[LABEL, b" rekey", &[self.label]])?;
            self.key = next;
            self.epoch = epoch;
            self.counter = 0;
        }
        Ok(())
    }
}

/// An established PQ inner session: one sending and one receiving direction.
pub struct Session {
    send: Dir,
    recv: Dir,
    closed: bool,
    send_closed: bool,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Session(send epoch {}, recv epoch {}, <keys redacted>)",
            self.send.epoch, self.recv.epoch
        )
    }
}

impl Session {
    fn new(
        binding: &ChannelBinding,
        ss: &[u8; 32],
        t: &[u8; 32],
        send_label: u8,
        recv_label: u8,
    ) -> Result<Self, PqcError> {
        Ok(Session {
            send: Dir::derive(binding, ss, t, send_label)?,
            recv: Dir::derive(binding, ss, t, recv_label)?,
            closed: false,
            send_closed: false,
        })
    }

    /// Seals one frame (header included) for the other side.
    pub fn seal_frame(&mut self, pt: &[u8]) -> Result<Vec<u8>, PqcError> {
        if pt.len() > MAX_FRAME_PLAINTEXT {
            return Err(PqcError::InvalidLength);
        }
        if self.send_closed {
            return Err(PqcError::Policy(EXHAUSTED));
        }
        // pt.len() <= MAX_FRAME_PLAINTEXT, so the length fits a u32.
        let header = lp(pt).map(|_| ((pt.len() + TAG_LEN) as u32).to_be_bytes())?;
        // Exact capacity: the plaintext is encrypted in place, never reallocated.
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + pt.len() + TAG_LEN);
        out.extend_from_slice(&header);
        out.extend_from_slice(pt);
        let tag = match aead::seal_in_place(
            &self.send.key,
            &self.send.nonce(),
            &self.send.aad(&header),
            &mut out[FRAME_HEADER_LEN..],
        ) {
            Ok(tag) => tag,
            Err(e) => {
                out.zeroize();
                return Err(e);
            }
        };
        out.extend_from_slice(&tag);
        if let Err(e) = self.send.advance() {
            // Never seal again under this key or reuse a nonce.
            self.send_closed = true;
            return Err(e);
        }
        Ok(out)
    }

    /// Opens the next frame from the other side. Any failure closes the
    /// receiving direction for good.
    pub fn open_frame(&mut self, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>, PqcError> {
        if self.closed {
            return Err(PqcError::Policy(CLOSED));
        }
        let r = self.open_inner(frame);
        if r.is_err() {
            self.closed = true;
        }
        r
    }

    fn open_inner(&mut self, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>, PqcError> {
        let header: [u8; FRAME_HEADER_LEN] = frame
            .get(..FRAME_HEADER_LEN)
            .and_then(|h| h.try_into().ok())
            .ok_or(PqcError::InvalidLength)?;
        let len = frame_len(&header)?;
        if frame.len() != FRAME_HEADER_LEN + len {
            return Err(PqcError::InvalidLength);
        }
        let split = frame.len() - TAG_LEN;
        let tag: [u8; TAG_LEN] = frame[split..]
            .try_into()
            .map_err(|_| PqcError::InvalidLength)?;
        let mut buf = Zeroizing::new(frame[FRAME_HEADER_LEN..split].to_vec());
        aead::open_in_place(
            &self.recv.key,
            &self.recv.nonce(),
            &self.recv.aad(&header),
            buf.as_mut_slice(),
            &tag,
        )?;
        self.recv.advance()?;
        Ok(buf)
    }

    /// The sending direction's key epoch.
    pub fn send_epoch(&self) -> u32 {
        self.send.epoch
    }

    /// The receiving direction's key epoch.
    pub fn recv_epoch(&self) -> u32 {
        self.recv.epoch
    }
}

/// The ciphertext-plus-tag length a frame header announces, checked against
/// the frame limits (so a reader never allocates for an oversized frame).
pub fn frame_len(header: &[u8; FRAME_HEADER_LEN]) -> Result<usize, PqcError> {
    let n = u32::from_be_bytes(*header) as usize;
    if !(TAG_LEN..=MAX_FRAME_PLAINTEXT + TAG_LEN).contains(&n) {
        return Err(PqcError::InvalidLength);
    }
    Ok(n)
}
