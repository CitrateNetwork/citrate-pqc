//! CPE-1: the recipient-sealed object envelope (profile P-ENV, lane 3.1).
//!
//! ```text
//! offset  len   field
//! 0       4     "CPE1"
//! 4       1     version 0x01
//! 5       1     kem  0x01 (X-Wing-768)
//! 6       1     aead 0x01 (AES-256-GCM)
//! 7       1     kdf  0x01 (HKDF-SHA-256)
//! 8       8     domain magic
//! 16      1120  X-Wing ciphertext
//! 1136    12    DEK-wrap nonce
//! 1148    48    wrapped DEK (32) || tag (16)
//! 1196    12    payload nonce
//! 1208    n+16  payload ciphertext || tag
//! ```
//!
//! `H` = bytes 0..16 (the fixed header). KEK = HKDF-SHA-256(salt = H,
//! ikm = X-Wing shared secret, info = domain KDF label). A fresh random DEK
//! encrypts the payload. Both AES-256-GCM calls use AAD = H || caller aad.
//! [`rewrap`] replaces bytes 16..1196 only, so the payload bytes never change.
//! Full specification: `docs/FORMATS.md`.

use rand_core::{CryptoRngCore, OsRng};
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{self, KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::kem::{self, HybridPublicKey, HybridSecretKey, KemCiphertext, CIPHERTEXT_LEN};
use crate::PqcError;

/// Format identifier.
pub const MAGIC: [u8; 4] = *b"CPE1";
/// Format version this build writes and reads.
pub const VERSION: u8 = 0x01;
const KEM_XWING: u8 = 0x01;
const AEAD_AES256GCM: u8 = 0x01;
const KDF_HKDF_SHA256: u8 = 0x01;

/// Length of the fixed header (identifier, version, algorithms, domain magic).
pub const FIXED_HEADER_LEN: usize = 16;
const KEM_CT_OFFSET: usize = FIXED_HEADER_LEN;
const DEK_NONCE_OFFSET: usize = KEM_CT_OFFSET + CIPHERTEXT_LEN;
const WRAPPED_DEK_OFFSET: usize = DEK_NONCE_OFFSET + NONCE_LEN;
const WRAPPED_DEK_LEN: usize = KEY_LEN + TAG_LEN;
/// Offset of the payload nonce; everything from here on is untouched by [`rewrap`].
pub const PAYLOAD_NONCE_OFFSET: usize = WRAPPED_DEK_OFFSET + WRAPPED_DEK_LEN;
const PAYLOAD_OFFSET: usize = PAYLOAD_NONCE_OFFSET + NONCE_LEN;
/// Length of a CPE-1 object with an empty payload (the fixed overhead).
pub const MIN_LEN: usize = PAYLOAD_OFFSET + TAG_LEN;

/// A sealing domain: the 8-byte magic written into every object and the HKDF
/// label for its key-encryption key. Every use (store, module, file kind) gets
/// its own domain; an object sealed in one domain never opens in another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Domain {
    /// Written at bytes 8..16 and authenticated.
    pub magic: [u8; 8],
    /// HKDF-SHA-256 `info` for the KEK. Must not be empty.
    pub hkdf_info: &'static [u8],
}

impl Domain {
    fn check(&self) -> Result<(), PqcError> {
        if self.hkdf_info.is_empty() {
            return Err(PqcError::Policy("CPE-1 domain KDF label must not be empty"));
        }
        Ok(())
    }

    fn header(&self) -> [u8; FIXED_HEADER_LEN] {
        let mut h = [0u8; FIXED_HEADER_LEN];
        h[..4].copy_from_slice(&MAGIC);
        h[4] = VERSION;
        h[5] = KEM_XWING;
        h[6] = AEAD_AES256GCM;
        h[7] = KDF_HKDF_SHA256;
        h[8..].copy_from_slice(&self.magic);
        h
    }
}

/// Seals `pt` to `pk` in domain `d`, bound to `aad`, with OS randomness.
pub fn seal(pk: &HybridPublicKey, d: &Domain, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, PqcError> {
    seal_with_rng(pk, d, aad, pt, &mut OsRng)
}

/// [`seal`] with a caller-supplied RNG. Crate-internal: a seeded or repeating
/// RNG repeats the KEM randomness, DEK and nonces, so it is reachable from
/// outside only through `hazmat` (tests). An RNG failure is [`PqcError::Rng`].
pub(crate) fn seal_with_rng(
    pk: &HybridPublicKey,
    d: &Domain,
    aad: &[u8],
    pt: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, PqcError> {
    d.check()?;
    let header = d.header();
    let full_aad = join(&header, aad);
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    let mut nonce = [0u8; NONCE_LEN];
    rng.try_fill_bytes(dek.as_mut())
        .map_err(|_| PqcError::Rng)?;
    rng.try_fill_bytes(&mut nonce).map_err(|_| PqcError::Rng)?;

    // Exact capacity: the vector never reallocates, so the plaintext copied in
    // below is encrypted in place and never left behind in a freed buffer.
    let mut out = Vec::with_capacity(MIN_LEN + pt.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&wrap_dek(pk, &header, &full_aad, &dek, d, rng)?);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(pt);
    let tag = match aead::seal_in_place(&dek, &nonce, &full_aad, &mut out[PAYLOAD_OFFSET..]) {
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

/// Opens a CPE-1 object. Any mismatch of key, domain, aad or bytes is
/// [`PqcError::Authentication`] and returns no plaintext. A wrong length is
/// [`PqcError::InvalidLength`]; an unknown identifier, version or algorithm byte
/// is [`PqcError::UnsupportedVersion`].
pub fn open(
    sk: &HybridSecretKey,
    d: &Domain,
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    let (_, full_aad, dek) = unwrap_dek(sk, d, aad, ct)?;
    let mut buf = Zeroizing::new(ct[PAYLOAD_OFFSET..ct.len() - TAG_LEN].to_vec());
    let (nonce, tag) = payload_nonce_and_tag(ct)?;
    aead::open_in_place(&dek, &nonce, &full_aad, buf.as_mut_slice(), &tag)?;
    Ok(buf)
}

/// Moves an object from `old` to `new` without touching the payload: the
/// payload is authenticated first (a damaged object is refused), then a fresh
/// X-Wing encapsulation to `new` wraps the same DEK. Bytes from
/// [`PAYLOAD_NONCE_OFFSET`] on are copied unchanged.
pub fn rewrap(
    old: &HybridSecretKey,
    new: &HybridPublicKey,
    d: &Domain,
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, PqcError> {
    let (header, full_aad, dek) = unwrap_dek(old, d, aad, ct)?;
    {
        let mut check = Zeroizing::new(ct[PAYLOAD_OFFSET..ct.len() - TAG_LEN].to_vec());
        let (nonce, tag) = payload_nonce_and_tag(ct)?;
        aead::open_in_place(&dek, &nonce, &full_aad, check.as_mut_slice(), &tag)?;
    }
    let mut out = Vec::with_capacity(ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&wrap_dek(new, &header, &full_aad, &dek, d, &mut OsRng)?);
    out.extend_from_slice(&ct[PAYLOAD_NONCE_OFFSET..]);
    Ok(out)
}

/// Bytes 16..1196: X-Wing ciphertext || DEK nonce || wrapped DEK.
fn wrap_dek(
    pk: &HybridPublicKey,
    header: &[u8; FIXED_HEADER_LEN],
    full_aad: &[u8],
    dek: &[u8; KEY_LEN],
    d: &Domain,
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, PqcError> {
    let (kem_ct, ss) = kem::encapsulate(pk, rng)?;
    let kek = aead::hkdf32(header, ss.as_bytes(), &[d.hkdf_info])?;
    let mut dek_nonce = [0u8; NONCE_LEN];
    rng.try_fill_bytes(&mut dek_nonce)
        .map_err(|_| PqcError::Rng)?;
    let mut wrapped = Zeroizing::new(*dek);
    let tag = aead::seal_in_place(&kek, &dek_nonce, full_aad, wrapped.as_mut())?;
    let mut out = Vec::with_capacity(PAYLOAD_NONCE_OFFSET - KEM_CT_OFFSET);
    out.extend_from_slice(kem_ct.as_bytes());
    out.extend_from_slice(&dek_nonce);
    out.extend_from_slice(wrapped.as_ref());
    out.extend_from_slice(&tag);
    Ok(out)
}

type Unwrapped = ([u8; FIXED_HEADER_LEN], Vec<u8>, Zeroizing<[u8; KEY_LEN]>);

/// Parses and checks the header, decapsulates and unwraps the DEK.
fn unwrap_dek(
    sk: &HybridSecretKey,
    d: &Domain,
    aad: &[u8],
    ct: &[u8],
) -> Result<Unwrapped, PqcError> {
    d.check()?;
    if ct.len() < MIN_LEN {
        return Err(PqcError::InvalidLength);
    }
    if ct[..4] != MAGIC {
        return Err(PqcError::UnsupportedVersion(0x00));
    }
    for (pos, want) in [
        (4, VERSION),
        (5, KEM_XWING),
        (6, AEAD_AES256GCM),
        (7, KDF_HKDF_SHA256),
    ] {
        if ct[pos] != want {
            return Err(PqcError::UnsupportedVersion(ct[pos]));
        }
    }
    // The magic is public; a plain comparison is fine. Mismatch is reported as
    // Authentication, the same as any other "not for this domain" failure.
    if ct[8..FIXED_HEADER_LEN] != d.magic {
        return Err(PqcError::Authentication);
    }
    let header = d.header();
    let full_aad = join(&header, aad);
    let kem_ct = KemCiphertext::from_bytes(&ct[KEM_CT_OFFSET..DEK_NONCE_OFFSET])?;
    let ss = kem::decapsulate(sk, &kem_ct)?;
    let kek = aead::hkdf32(&header, ss.as_bytes(), &[d.hkdf_info])?;
    let dek_nonce = array::<NONCE_LEN>(&ct[DEK_NONCE_OFFSET..WRAPPED_DEK_OFFSET])?;
    let mut dek = Zeroizing::new(array::<KEY_LEN>(
        &ct[WRAPPED_DEK_OFFSET..WRAPPED_DEK_OFFSET + KEY_LEN],
    )?);
    let tag = array::<TAG_LEN>(&ct[WRAPPED_DEK_OFFSET + KEY_LEN..PAYLOAD_NONCE_OFFSET])?;
    aead::open_in_place(&kek, &dek_nonce, &full_aad, dek.as_mut(), &tag)?;
    Ok((header, full_aad, dek))
}

fn payload_nonce_and_tag(ct: &[u8]) -> Result<([u8; NONCE_LEN], [u8; TAG_LEN]), PqcError> {
    Ok((
        array::<NONCE_LEN>(&ct[PAYLOAD_NONCE_OFFSET..PAYLOAD_OFFSET])?,
        array::<TAG_LEN>(&ct[ct.len() - TAG_LEN..])?,
    ))
}

fn array<const N: usize>(s: &[u8]) -> Result<[u8; N], PqcError> {
    s.try_into().map_err(|_| PqcError::InvalidLength)
}

fn join(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(a.len() + b.len());
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v
}
