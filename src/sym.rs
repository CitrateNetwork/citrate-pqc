//! CPS-1: the symmetric value format for long-lived keys with a high write
//! volume (profile P-SYM, lane 3.1).
//!
//! ```text
//! "CPS1" | version 0x01 | salt (32) | nonce (12) | ciphertext || tag (16)
//! value key = HKDF-SHA-256(salt = salt, ikm = SymKey,
//!                          info = "citrate-pqc/cps1" || u64be(len(aad)) || aad)
//! AES-256-GCM AAD = "CPS1" || 0x01 || aad
//! ```
//!
//! Every value gets its own AES key from a fresh 256-bit salt, so random
//! collisions of nonces under one long-lived key are not a practical risk at
//! any write volume (the stores this replaces used AES-256-GCM-SIV for that,
//! which is not NIST approved). This is NOT nonce-misuse resistance: if the RNG
//! repeats, the salt (so the value key) and the nonce repeat together, which
//! is worse than a repeated AES-GCM-SIV nonce. It relies on a working CSPRNG.
//! Full specification: `docs/FORMATS.md`.

use core::fmt;

use rand_core::{CryptoRngCore, OsRng};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aead::{self, KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::PqcError;

/// Format identifier.
pub const CPS1_MAGIC: [u8; 4] = *b"CPS1";
/// Format version this build writes and reads.
pub const CPS1_VERSION: u8 = 0x01;
const HEADER_LEN: usize = 5;
/// Length of the per-value salt.
pub const CPS1_SALT_LEN: usize = 32;
const NONCE_OFFSET: usize = HEADER_LEN + CPS1_SALT_LEN;
const CT_OFFSET: usize = NONCE_OFFSET + NONCE_LEN;
/// Length of a CPS-1 value with an empty plaintext (the fixed overhead).
pub const CPS1_MIN_LEN: usize = CT_OFFSET + TAG_LEN;
const INFO_LABEL: &[u8] = b"citrate-pqc/cps1";

/// A 32-byte long-lived symmetric key. Wiped on drop; `Debug` is redacted.
/// No public `zeroize()`: a wiped key would still be a usable, known key.
pub struct SymKey([u8; KEY_LEN]);

impl SymKey {
    /// Parses a stored key. Any length other than 32 is [`PqcError::InvalidLength`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let arr: [u8; KEY_LEN] = bytes.try_into().map_err(|_| PqcError::InvalidLength)?;
        Ok(SymKey(arr))
    }

    /// A fresh key from the CSPRNG.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Result<Self, PqcError> {
        let mut k = SymKey([0u8; KEY_LEN]);
        rng.try_fill_bytes(&mut k.0).map_err(|_| PqcError::Rng)?;
        Ok(k)
    }

    /// The key bytes, for sealing into a key store. Handle as secret.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for SymKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SymKey {}

impl fmt::Debug for SymKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SymKey(<redacted>)")
    }
}

/// Seals one value under `k`, bound to `aad`, with OS randomness.
pub fn seal_value(k: &SymKey, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, PqcError> {
    seal_value_with_rng(k, aad, pt, &mut OsRng)
}

/// [`seal_value`] with a caller-supplied RNG. Crate-internal: a seeded or
/// repeating RNG repeats the salt (so the value key) and the nonce, so it is
/// reachable from outside only through `hazmat` (tests). An RNG failure is
/// [`PqcError::Rng`].
pub(crate) fn seal_value_with_rng(
    k: &SymKey,
    aad: &[u8],
    pt: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, PqcError> {
    let mut salt = [0u8; CPS1_SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rng.try_fill_bytes(&mut salt).map_err(|_| PqcError::Rng)?;
    rng.try_fill_bytes(&mut nonce).map_err(|_| PqcError::Rng)?;
    let vk = value_key(k, &salt, aad)?;
    // Exact capacity, so the plaintext is encrypted in place with no stale copy.
    let mut out = Vec::with_capacity(CPS1_MIN_LEN + pt.len());
    out.extend_from_slice(&CPS1_MAGIC);
    out.push(CPS1_VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(pt);
    let tag = match aead::seal_in_place(&vk, &nonce, &gcm_aad(aad), &mut out[CT_OFFSET..]) {
        Ok(tag) => tag,
        Err(e) => {
            // Still plaintext: wipe before the buffer is freed.
            out.zeroize();
            return Err(e);
        }
    };
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Opens one value. Wrong key, aad or any changed byte is
/// [`PqcError::Authentication`]; too short is [`PqcError::InvalidLength`]; an
/// unknown identifier or version is [`PqcError::UnsupportedVersion`].
pub fn open_value(k: &SymKey, aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    if ct.len() < CPS1_MIN_LEN {
        return Err(PqcError::InvalidLength);
    }
    if ct[..4] != CPS1_MAGIC {
        return Err(PqcError::UnsupportedVersion(0x00));
    }
    if ct[4] != CPS1_VERSION {
        return Err(PqcError::UnsupportedVersion(ct[4]));
    }
    let salt = array::<CPS1_SALT_LEN>(&ct[HEADER_LEN..NONCE_OFFSET])?;
    let nonce = array::<NONCE_LEN>(&ct[NONCE_OFFSET..CT_OFFSET])?;
    let tag = array::<TAG_LEN>(&ct[ct.len() - TAG_LEN..])?;
    let vk = value_key(k, &salt, aad)?;
    let mut buf = Zeroizing::new(ct[CT_OFFSET..ct.len() - TAG_LEN].to_vec());
    aead::open_in_place(&vk, &nonce, &gcm_aad(aad), buf.as_mut_slice(), &tag)?;
    Ok(buf)
}

fn value_key(
    k: &SymKey,
    salt: &[u8; CPS1_SALT_LEN],
    aad: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, PqcError> {
    let len = (aad.len() as u64).to_be_bytes();
    aead::hkdf32(salt, &k.0, &[INFO_LABEL, &len, aad])
}

fn gcm_aad(aad: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(HEADER_LEN + aad.len());
    v.extend_from_slice(&CPS1_MAGIC);
    v.push(CPS1_VERSION);
    v.extend_from_slice(aad);
    v
}

fn array<const N: usize>(s: &[u8]) -> Result<[u8; N], PqcError> {
    s.try_into().map_err(|_| PqcError::InvalidLength)
}
