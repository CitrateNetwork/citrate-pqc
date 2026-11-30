//! Release artifact formats (federation profile P-RELEASE, L9-WP18): the messages Citrate release
//! signatures cover, in one place for the signer (release tooling, `sign`) and every verifier.
//!
//! Core update (the PQ half of an updater feed entry; Citrate Core `lanes/l9/update_pq_sig.rs`
//! checks the same bytes, frozen by `golden/release-update-v1.json`):
//!
//! ```text
//! msg = "citrate-core/update-pq/v1" || 0x00 || lp(version) || lp(target) || SHA-512(artifact)
//! lp(x) = u32 big-endian length of x || x
//! feed entry: "pq": { "alg": "ml-dsa-65", "ed25519": b64(64), "sig": b64(3309), "sha512": hex(64) }
//! ```
//!
//! The signature is a [`crate::sig::DualSignature`] (Ed25519 + ML-DSA-65) over `msg`, so a valid
//! signature cannot be moved to another version, another platform or another artifact.

use crate::PqcError;

/// Domain of the Core update message (frozen once a release carries it).
pub const UPDATE_DOMAIN: &[u8] = b"citrate-core/update-pq/v1";

/// The `alg` value of a feed `pq` object (P-RELEASE: ML-DSA-65).
pub const UPDATE_ALG: &str = "ml-dsa-65";

/// The message an update's dual signature covers. A field longer than `u32::MAX` bytes is
/// `InvalidLength` (no length is ever truncated or saturated).
pub fn update_message(
    version: &str,
    target: &str,
    artifact_sha512: &[u8; 64],
) -> Result<Vec<u8>, PqcError> {
    let mut m = Vec::with_capacity(UPDATE_DOMAIN.len() + 9 + version.len() + target.len() + 64);
    m.extend_from_slice(UPDATE_DOMAIN);
    m.push(0x00);
    for field in [version.as_bytes(), target.as_bytes()] {
        let len = u32::try_from(field.len()).map_err(|_| PqcError::InvalidLength)?;
        m.extend_from_slice(&len.to_be_bytes());
        m.extend_from_slice(field);
    }
    m.extend_from_slice(artifact_sha512);
    Ok(m)
}

/// Sign an update (release tooling only, `sign` feature): the dual signature over
/// [`update_message`] with the release Ed25519 seed and the ML-DSA-65 release key. Another PQ
/// algorithm is refused (P-RELEASE fixes ML-DSA-65 for updates).
#[cfg(feature = "sign")]
pub fn sign_update(
    ed25519_seed: &[u8; 32],
    pq: &crate::sig::PqSigningKey,
    version: &str,
    target: &str,
    artifact_sha512: &[u8; 64],
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<crate::sig::DualSignature, PqcError> {
    if pq.alg() != crate::sig::PqSigAlg::MlDsa65 {
        return Err(PqcError::Policy(
            "updates are signed with ML-DSA-65 (P-RELEASE)",
        ));
    }
    let msg = update_message(version, target, artifact_sha512)?;
    crate::sig::sign_dual(ed25519_seed, pq, &msg, rng)
}
