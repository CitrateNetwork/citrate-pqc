//! Component and derandomized functions, behind the `hazmat` feature.
//!
//! These exist for known-answer testing (NIST ACVP, C2SP/CCTV, Wycheproof, the
//! X-Wing draft vectors) and for the read-only legacy readers. They are not an
//! application API:
//!
//! - [`xwing_encapsulate_derand`] and [`mlkem768::encaps_internal`] take the
//!   encapsulation randomness as an argument. Reusing it reveals the shared
//!   secret to anyone who saw both ciphertexts.
//! - [`x25519`] returns the raw RFC 7748 output, including the all-zero output
//!   for low-order points.
//!
//! A consumer crate never enables `hazmat`. A CI tripwire that fails any
//! consumer graph enabling it is planned for the assurance ratchet (L9-WP19);
//! until it lands, reviewers check consumer Cargo.toml edits by hand.

use libcrux_ml_kem::mlkem768 as mlkem768_raw;
use libcrux_ml_kem::mlkem768::{MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::kem::{self, HybridPublicKey, KemCiphertext, MlKemSecret, SharedSecret};
use crate::PqcError;

/// X-Wing `EncapsulateDerand(pk, eseed)`, `eseed = m (32) || ek_X (32)`.
pub fn xwing_encapsulate_derand(
    pk: &HybridPublicKey,
    eseed: &[u8; 64],
) -> Result<(KemCiphertext, SharedSecret), PqcError> {
    kem::encapsulate_derand(pk, eseed)
}

/// Raw X25519 (RFC 7748 section 5): `k` is clamped, the top bit of `u` is masked.
pub fn x25519(k: &[u8; 32], u: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let sk = StaticSecret::from(*k);
    let ss = sk.diffie_hellman(&XPublicKey::from(*u));
    Zeroizing::new(*ss.as_bytes())
}

/// ML-KEM-768 component functions (FIPS 203 internal functions and key checks).
pub mod mlkem768 {
    use super::*;

    /// Encapsulation key length (1184).
    pub const EK_LEN: usize = 1184;
    /// Decapsulation key length (2400).
    pub const DK_LEN: usize = 2400;
    /// Ciphertext length (1088).
    pub const CT_LEN: usize = 1088;

    /// `ML-KEM.KeyGen_internal(d, z)` (FIPS 203 Algorithm 16): returns `(ek, dk)`.
    pub fn keygen_internal(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_LEN], Zeroizing<[u8; DK_LEN]>) {
        let mut dz = Zeroizing::new([0u8; 64]);
        {
            let (a, b) = dz.split_at_mut(32);
            a.copy_from_slice(d);
            b.copy_from_slice(z);
        }
        let (sk, pk) = super::mlkem768_raw::generate_key_pair(*dz).into_parts();
        let secret = MlKemSecret(sk);
        let mut dk = Zeroizing::new([0u8; DK_LEN]);
        dk.copy_from_slice(secret.0.as_slice());
        (*pk.as_slice(), dk)
    }

    /// `ML-KEM.Encaps_internal(ek, m)` (FIPS 203 Algorithm 17) after the 7.2
    /// encapsulation key check: returns `(c, K)`.
    pub fn encaps_internal(
        ek: &[u8],
        m: &[u8; 32],
    ) -> Result<([u8; CT_LEN], Zeroizing<[u8; 32]>), PqcError> {
        let ek: [u8; EK_LEN] = ek.try_into().map_err(|_| PqcError::InvalidLength)?;
        let ek = MlKem768PublicKey::from(ek);
        if !super::mlkem768_raw::validate_public_key(&ek) {
            return Err(PqcError::Policy(
                "ML-KEM-768 encapsulation key fails the FIPS 203 7.2 modulus check",
            ));
        }
        let (c, k) = super::mlkem768_raw::encapsulate(&ek, *m);
        Ok((*c.as_slice(), Zeroizing::new(k)))
    }

    /// `ML-KEM.Decaps_internal(dk, c)` (FIPS 203 Algorithm 18), with implicit
    /// rejection. Lengths are checked; the 7.3 hash check is
    /// [`check_decapsulation_key`].
    pub fn decaps(dk: &[u8], c: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
        if dk.len() != DK_LEN || c.len() != CT_LEN {
            return Err(PqcError::InvalidLength);
        }
        let mut dk_arr = Zeroizing::new([0u8; DK_LEN]);
        dk_arr.copy_from_slice(dk);
        let secret = MlKemSecret(MlKem768PrivateKey::from(&*dk_arr));
        let c: [u8; CT_LEN] = c.try_into().map_err(|_| PqcError::InvalidLength)?;
        let k = super::mlkem768_raw::decapsulate(&secret.0, &MlKem768Ciphertext::from(c));
        Ok(Zeroizing::new(k))
    }

    /// FIPS 203 7.2 encapsulation key check (length and modulus).
    pub fn check_encapsulation_key(ek: &[u8]) -> bool {
        match <[u8; EK_LEN]>::try_from(ek) {
            Ok(arr) => super::mlkem768_raw::validate_public_key(&MlKem768PublicKey::from(arr)),
            Err(_) => false,
        }
    }

    /// FIPS 203 7.3 decapsulation key check (length and the H(ek) hash check).
    pub fn check_decapsulation_key(dk: &[u8]) -> bool {
        if dk.len() != DK_LEN {
            return false;
        }
        let mut dk_arr = Zeroizing::new([0u8; DK_LEN]);
        dk_arr.copy_from_slice(dk);
        let secret = MlKemSecret(MlKem768PrivateKey::from(&*dk_arr));
        // libcrux 0.0.10 exports `validate_private_key_only` only from its
        // backend submodules; the top-level check takes a ciphertext only for
        // its size type, so a default one is passed.
        super::mlkem768_raw::validate_private_key(&secret.0, &MlKem768Ciphertext::default())
    }
}

/// Raw AES-256-GCM seal (96-bit nonce): returns ciphertext || tag. For the
/// Wycheproof known-answer tests of the backend CPE-1 and CPS-1 use. Reusing a
/// (key, nonce) pair breaks confidentiality and integrity.
pub fn aes256gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, PqcError> {
    let mut buf = pt.to_vec();
    let tag = match crate::aead::seal_in_place(key, nonce, aad, &mut buf) {
        Ok(tag) => tag,
        Err(e) => {
            zeroize::Zeroize::zeroize(&mut buf);
            return Err(e);
        }
    };
    buf.extend_from_slice(&tag);
    Ok(buf)
}

/// Raw AES-256-GCM open of ciphertext || tag.
pub fn aes256gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    let split = ct_tag
        .len()
        .checked_sub(16)
        .ok_or(PqcError::InvalidLength)?;
    let tag: [u8; 16] = ct_tag[split..]
        .try_into()
        .map_err(|_| PqcError::InvalidLength)?;
    let mut buf = Zeroizing::new(ct_tag[..split].to_vec());
    crate::aead::open_in_place(key, nonce, aad, buf.as_mut_slice(), &tag)?;
    Ok(buf)
}

/// Raw HKDF-SHA-256 (RFC 5869) to `len` bytes; more than 255 * 32 is
/// [`PqcError::InvalidLength`].
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    crate::aead::hkdf(salt, ikm, info, len)
}

/// CPE-1 seal with a caller-supplied RNG (tests only). A seeded or repeating
/// RNG repeats the KEM randomness, DEK and nonces.
pub fn cpe1_seal_with_rng(
    pk: &crate::kem::HybridPublicKey,
    d: &crate::envelope::Domain,
    aad: &[u8],
    pt: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<Vec<u8>, PqcError> {
    crate::envelope::seal_with_rng(pk, d, aad, pt, rng)
}

/// CPS-1 seal with a caller-supplied RNG (tests only). A seeded or repeating
/// RNG repeats the salt (so the value key) and the nonce.
pub fn cps1_seal_with_rng(
    k: &crate::sym::SymKey,
    aad: &[u8],
    pt: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<Vec<u8>, PqcError> {
    crate::sym::seal_value_with_rng(k, aad, pt, rng)
}

/// ML-DSA-65 verify (FIPS 204, pure, caller-chosen context), for the KATs.
#[cfg(feature = "sig")]
pub fn mldsa65_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    crate::sig::mldsa65_verify(pk, msg, ctx, sig)
}

/// SLH-DSA-SHA2-128s verify (FIPS 205, pure, caller-chosen context), for the KATs.
#[cfg(feature = "sig")]
pub fn slhdsa_sha2_128s_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    crate::sig::slhdsa_sha2_128s_verify(pk, msg, ctx, sig)
}

/// Ed25519 strict verify over the raw message (no dual-signature prefix), for the KATs.
#[cfg(feature = "sig")]
pub fn ed25519_verify_strict(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    crate::sig::ed25519_verify_strict(pk, msg, sig)
}
