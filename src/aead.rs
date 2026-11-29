//! Internal AES-256-GCM (SP 800-38D) and HKDF-SHA-256 (RFC 5869, SP 800-56C
//! Rev. 2 two-step) helpers shared by CPE-1 and CPS-1. 96-bit nonces and
//! 128-bit tags only. Every key is a fixed 32-byte array, so no length can be
//! wrong at run time.

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::PqcError;

pub(crate) const KEY_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const TAG_LEN: usize = 16;

fn cipher(key: &[u8; KEY_LEN]) -> Aes256Gcm {
    // The `aes`, `ghash` and `polyval` `zeroize` features wipe the round keys
    // and the hash key and state on drop.
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key))
}

/// Encrypts `buf` in place and returns the tag.
pub(crate) fn seal_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], PqcError> {
    let tag = cipher(key)
        .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, buf)
        // Only a plaintext over the GCM limit (2^36 - 32 bytes) fails.
        .map_err(|_| PqcError::InvalidLength)?;
    Ok(tag.into())
}

/// Verifies the tag, then decrypts `buf` in place. The tag is checked (in
/// constant time) before any keystream is applied, so on failure `buf` still
/// holds ciphertext.
pub(crate) fn open_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), PqcError> {
    cipher(key)
        .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, buf, Tag::from_slice(tag))
        .map_err(|_| PqcError::Authentication)
}

/// HKDF-SHA-256 to a 32-byte key. `info` is the concatenation of the parts.
pub(crate) fn hkdf32(
    salt: &[u8],
    ikm: &[u8],
    info: &[&[u8]],
) -> Result<Zeroizing<[u8; KEY_LEN]>, PqcError> {
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand_multi_info(info, okm.as_mut())
        .map_err(|_| PqcError::InvalidLength)?;
    Ok(okm)
}

/// HKDF-SHA-256 with a caller-chosen output length (hazmat and KATs).
#[cfg(feature = "hazmat")]
pub(crate) fn hkdf(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    let mut okm = Zeroizing::new(vec![0u8; len]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, okm.as_mut())
        .map_err(|_| PqcError::InvalidLength)?;
    Ok(okm)
}
