//! Dual signatures: Ed25519 plus one post-quantum signature (profile P-SIG,
//! lane 3.1 `sig`, E15.8).
//!
//! A [`DualSignature`] carries an Ed25519 signature (RFC 8032, strict
//! verification) and an ML-DSA-65 (FIPS 204) or SLH-DSA-SHA2-128s (FIPS 205)
//! signature over the same message. Both halves are domain separated by
//! [`DUAL_CONTEXT`]:
//!
//! ```text
//! PQ half:      ML-DSA.Sign / SLH-DSA.Sign(sk, msg, ctx = DUAL_CONTEXT)   (pure, external interface)
//! Ed25519 half: Ed25519.Sign(sk, DUAL_CONTEXT || 0x00 || pq_alg || msg)
//! ```
//!
//! The Ed25519 half signs the PQ algorithm byte, so a signature cannot be
//! relabelled to another PQ algorithm. [`verify_dual`] has two policies and no
//! "either": [`DualPolicy::RequireBoth`] needs a pinned PQ key and both halves
//! valid; [`DualPolicy::ClassicalOnly`] checks Ed25519 alone and is refused
//! when a PQ key is pinned, so a caller cannot downgrade a pinned verifier.
//!
//! Verification is the shipped API. Key generation and signing are behind the
//! `sign` feature, for release tooling only.

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};

use crate::PqcError;

/// The context string of both halves (FIPS 204/205 `ctx`, and the Ed25519 prefix).
pub const DUAL_CONTEXT: &[u8] = b"citrate-pqc/dual-sig/v1";
const ED25519_SIG_LEN: usize = 64;
const MLDSA65_PK_LEN: usize = 1952;
const MLDSA65_SIG_LEN: usize = 3309;
const SLHDSA128S_PK_LEN: usize = 32;
const SLHDSA128S_SIG_LEN: usize = 7856;

const NEED_PQ: &str = "pq signature required";

/// PQ signature algorithm codes used in Citrate formats (frozen).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PqSigAlg {
    /// ML-DSA-65 (FIPS 204), pure, external interface.
    MlDsa65 = 0x01,
    /// SLH-DSA-SHA2-128s (FIPS 205), pure, external interface.
    SlhDsaSha2_128s = 0x02,
}

impl PqSigAlg {
    /// Public key length for this algorithm.
    pub const fn public_key_len(self) -> usize {
        match self {
            PqSigAlg::MlDsa65 => MLDSA65_PK_LEN,
            PqSigAlg::SlhDsaSha2_128s => SLHDSA128S_PK_LEN,
        }
    }

    /// Signature length for this algorithm.
    pub const fn signature_len(self) -> usize {
        match self {
            PqSigAlg::MlDsa65 => MLDSA65_SIG_LEN,
            PqSigAlg::SlhDsaSha2_128s => SLHDSA128S_SIG_LEN,
        }
    }
}

impl TryFrom<u8> for PqSigAlg {
    type Error = PqcError;
    fn try_from(b: u8) -> Result<Self, PqcError> {
        match b {
            0x01 => Ok(PqSigAlg::MlDsa65),
            0x02 => Ok(PqSigAlg::SlhDsaSha2_128s),
            other => Err(PqcError::UnsupportedVersion(other)),
        }
    }
}

/// An Ed25519 signature and a PQ signature over the same message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualSignature {
    /// Ed25519 over `DUAL_CONTEXT || 0x00 || pq_alg || msg`.
    pub classical_ed25519: [u8; 64],
    /// The PQ algorithm of [`DualSignature::pq`].
    pub pq_alg: PqSigAlg,
    /// The PQ signature over `msg` with context [`DUAL_CONTEXT`]; may be empty
    /// for a classical-only signer.
    pub pq: Vec<u8>,
}

/// What a verifier requires. There is deliberately no "either" policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DualPolicy {
    /// Ed25519 only. Refused when a PQ key is pinned.
    ClassicalOnly,
    /// A pinned PQ key, and both halves valid.
    RequireBoth,
}

fn classical_message(alg: PqSigAlg, msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DUAL_CONTEXT.len() + 2 + msg.len());
    m.extend_from_slice(DUAL_CONTEXT);
    m.push(0x00);
    m.push(alg as u8);
    m.extend_from_slice(msg);
    m
}

/// Verifies `sig` over `msg` under `policy`.
///
/// - Ed25519 half invalid: [`PqcError::Authentication`].
/// - `RequireBoth` with no pinned PQ key, an empty or invalid PQ half:
///   `Policy("pq signature required")`.
/// - A pinned PQ key of another algorithm or length, or `ClassicalOnly` with a
///   pinned PQ key: [`PqcError::Policy`].
pub fn verify_dual(
    policy: DualPolicy,
    msg: &[u8],
    sig: &DualSignature,
    ed25519_pk: &[u8; 32],
    pq_pk: Option<&[u8]>,
) -> Result<(), PqcError> {
    if policy == DualPolicy::ClassicalOnly && pq_pk.is_some() {
        return Err(PqcError::Policy(
            "a PQ key is pinned: ClassicalOnly is refused, use RequireBoth",
        ));
    }
    let classical_ok = ed25519_verify_strict(
        ed25519_pk,
        &classical_message(sig.pq_alg, msg),
        &sig.classical_ed25519,
    );
    if policy == DualPolicy::RequireBoth {
        let pk = pq_pk.ok_or(PqcError::Policy(NEED_PQ))?;
        if pk.len() != sig.pq_alg.public_key_len() {
            return Err(PqcError::Policy(
                "pinned PQ key does not match the signature algorithm",
            ));
        }
        let pq_ok = !sig.pq.is_empty() && pq_verify(sig.pq_alg, pk, msg, DUAL_CONTEXT, &sig.pq);
        if !classical_ok {
            return Err(PqcError::Authentication);
        }
        if !pq_ok {
            return Err(PqcError::Policy(NEED_PQ));
        }
        return Ok(());
    }
    if classical_ok {
        Ok(())
    } else {
        Err(PqcError::Authentication)
    }
}

pub(crate) fn pq_verify(alg: PqSigAlg, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    match alg {
        PqSigAlg::MlDsa65 => mldsa65_verify(pk, msg, ctx, sig),
        PqSigAlg::SlhDsaSha2_128s => slhdsa_sha2_128s_verify(pk, msg, ctx, sig),
    }
}

/// ML-DSA-65 verify (FIPS 204 Algorithm 3, pure). Wrong lengths are `false`.
pub(crate) fn mldsa65_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    use libcrux_ml_dsa::ml_dsa_65::{verify, MLDSA65Signature, MLDSA65VerificationKey};
    let (Ok(pk), Ok(sig)) = (
        <[u8; MLDSA65_PK_LEN]>::try_from(pk),
        <[u8; MLDSA65_SIG_LEN]>::try_from(sig),
    ) else {
        return false;
    };
    verify(
        &MLDSA65VerificationKey::new(pk),
        msg,
        ctx,
        &MLDSA65Signature::new(sig),
    )
    .is_ok()
}

/// SLH-DSA-SHA2-128s verify (FIPS 205 Algorithm 24, pure). Wrong lengths are `false`.
pub(crate) fn slhdsa_sha2_128s_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    use slh_dsa::{Sha2_128s, Signature, VerifyingKey};
    let (Ok(pk), Ok(sig)) = (
        VerifyingKey::<Sha2_128s>::try_from(pk),
        Signature::<Sha2_128s>::try_from(sig),
    ) else {
        return false;
    };
    pk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

/// Ed25519 strict verify (RFC 8032 with canonical-encoding and small-order
/// checks). Wrong lengths are `false`.
pub(crate) fn ed25519_verify_strict(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <[u8; 32]>::try_from(pk),
        <[u8; ED25519_SIG_LEN]>::try_from(sig),
    ) else {
        return false;
    };
    match EdVerifyingKey::from_bytes(&pk) {
        Ok(vk) => vk
            .verify_strict(msg, &EdSignature::from_bytes(&sig))
            .is_ok(),
        Err(_) => false,
    }
}

#[cfg(feature = "sign")]
pub use signing::{ed25519_public_key, sign_dual, PqSigningKey};

#[cfg(feature = "sign")]
mod signing {
    use core::fmt;

    use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
    use rand_core::CryptoRngCore;
    use slh_dsa::signature::Keypair;
    use zeroize::Zeroizing;

    use super::{classical_message, DualSignature, PqSigAlg, DUAL_CONTEXT};
    use crate::PqcError;

    /// A PQ signing key, kept as its seed and expanded per signature. Release
    /// tooling only (`sign` feature). Wiped on drop; `Debug` is redacted.
    pub struct PqSigningKey {
        alg: PqSigAlg,
        // ML-DSA-65: the 32-byte key-generation seed. SLH-DSA-128s: sk_seed ||
        // sk_prf || pk_seed (3 x 16 bytes).
        seed: Zeroizing<Vec<u8>>,
    }

    impl fmt::Debug for PqSigningKey {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "PqSigningKey({:?}, <redacted>)", self.alg)
        }
    }

    impl PqSigningKey {
        /// A fresh key for `alg` from the CSPRNG; returns the key and its public key.
        pub fn generate(
            alg: PqSigAlg,
            rng: &mut impl CryptoRngCore,
        ) -> Result<(Self, Vec<u8>), PqcError> {
            let mut seed = Zeroizing::new(vec![0u8; seed_len(alg)]);
            rng.try_fill_bytes(seed.as_mut_slice())
                .map_err(|_| PqcError::Rng)?;
            let key = PqSigningKey { alg, seed };
            let pk = key.public_key()?;
            Ok((key, pk))
        }

        /// The key for `alg` from its seed, as the key ceremony loads it back from its
        /// offline copy; returns the key and its public key. ML-DSA-65: the 32-byte FIPS 204
        /// key-generation seed (xi). SLH-DSA-SHA2-128s: SK.seed || SK.prf || PK.seed (FIPS 205
        /// `slh_keygen_internal`), 48 bytes. Any other length is `InvalidLength`; an all-zero
        /// seed (an unfilled buffer, never a ceremony key) is refused as `Policy`.
        pub fn from_seed(alg: PqSigAlg, seed: &[u8]) -> Result<(Self, Vec<u8>), PqcError> {
            if seed.len() != seed_len(alg) {
                return Err(PqcError::InvalidLength);
            }
            // No early exit: every byte is read whatever the seed holds.
            if seed.iter().fold(0u8, |acc, b| acc | b) == 0 {
                return Err(PqcError::Policy("an all-zero PQ signing seed is refused"));
            }
            let key = PqSigningKey {
                alg,
                seed: Zeroizing::new(seed.to_vec()),
            };
            let pk = key.public_key()?;
            Ok((key, pk))
        }

        /// A copy of the seed, wiped on drop, for the key ceremony's offline backup (the
        /// same bytes [`PqSigningKey::from_seed`] takes). Release tooling only: never log it,
        /// never put it in argv or the environment.
        pub fn export_seed(&self) -> Zeroizing<Vec<u8>> {
            Zeroizing::new(self.seed.to_vec())
        }

        /// The algorithm of this key.
        pub fn alg(&self) -> PqSigAlg {
            self.alg
        }

        /// The public key.
        pub fn public_key(&self) -> Result<Vec<u8>, PqcError> {
            match self.alg {
                PqSigAlg::MlDsa65 => Ok(self.mldsa()?.verification_key.as_slice().to_vec()),
                PqSigAlg::SlhDsaSha2_128s => Ok(self.slh()?.verifying_key().to_vec()),
            }
        }

        fn mldsa(&self) -> Result<libcrux_ml_dsa::ml_dsa_65::MLDSA65KeyPair, PqcError> {
            let seed: [u8; 32] = self
                .seed
                .as_slice()
                .try_into()
                .map_err(|_| PqcError::InvalidLength)?;
            let seed = Zeroizing::new(seed);
            Ok(libcrux_ml_dsa::ml_dsa_65::generate_key_pair(*seed))
        }

        fn slh(&self) -> Result<slh_dsa::SigningKey<slh_dsa::Sha2_128s>, PqcError> {
            let s = self.seed.as_slice();
            if s.len() != 48 {
                return Err(PqcError::InvalidLength);
            }
            Ok(
                slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(
                    &s[..16],
                    &s[16..32],
                    &s[32..],
                ),
            )
        }

        /// ML-DSA-65 with a caller context (the `jws` cosignature uses the empty context, as
        /// the identity authority does). Any other algorithm is `Policy`.
        #[cfg(feature = "jws")]
        pub(crate) fn sign_mldsa65_ctx(
            &self,
            msg: &[u8],
            ctx: &[u8],
            rng: &mut impl CryptoRngCore,
        ) -> Result<Vec<u8>, PqcError> {
            if self.alg != PqSigAlg::MlDsa65 {
                return Err(PqcError::Policy("not an ML-DSA-65 key"));
            }
            let mut rnd = Zeroizing::new([0u8; 32]);
            rng.try_fill_bytes(rnd.as_mut())
                .map_err(|_| PqcError::Rng)?;
            let kp = self.mldsa()?;
            libcrux_ml_dsa::ml_dsa_65::sign(&kp.signing_key, msg, ctx, *rnd)
                .map(|s| s.as_slice().to_vec())
                .map_err(|_| PqcError::Policy("ML-DSA-65 signing failed"))
        }

        fn sign_pq(&self, msg: &[u8], rng: &mut impl CryptoRngCore) -> Result<Vec<u8>, PqcError> {
            match self.alg {
                PqSigAlg::MlDsa65 => {
                    let mut rnd = Zeroizing::new([0u8; 32]);
                    rng.try_fill_bytes(rnd.as_mut())
                        .map_err(|_| PqcError::Rng)?;
                    let kp = self.mldsa()?;
                    libcrux_ml_dsa::ml_dsa_65::sign(&kp.signing_key, msg, DUAL_CONTEXT, *rnd)
                        .map(|s| s.as_slice().to_vec())
                        .map_err(|_| PqcError::Policy("ML-DSA-65 signing failed"))
                }
                PqSigAlg::SlhDsaSha2_128s => {
                    let mut rnd = Zeroizing::new([0u8; 16]);
                    rng.try_fill_bytes(rnd.as_mut())
                        .map_err(|_| PqcError::Rng)?;
                    self.slh()?
                        .try_sign_with_context(msg, DUAL_CONTEXT, Some(rnd.as_ref()))
                        .map(|s| s.to_vec())
                        .map_err(|_| PqcError::Policy("SLH-DSA signing failed"))
                }
            }
        }
    }

    /// Seed length per algorithm: ML-DSA-65 xi (32), SLH-DSA-128s three 16-byte seeds (48).
    const fn seed_len(alg: PqSigAlg) -> usize {
        match alg {
            PqSigAlg::MlDsa65 => 32,
            PqSigAlg::SlhDsaSha2_128s => 48,
        }
    }

    /// The Ed25519 public key of a 32-byte Ed25519 seed.
    pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
        EdSigningKey::from_bytes(seed).verifying_key().to_bytes()
    }

    /// Signs `msg` with both keys (release tooling only).
    pub fn sign_dual(
        ed25519_seed: &[u8; 32],
        pq: &PqSigningKey,
        msg: &[u8],
        rng: &mut impl CryptoRngCore,
    ) -> Result<DualSignature, PqcError> {
        let pq_sig = pq.sign_pq(msg, rng)?;
        let ed = EdSigningKey::from_bytes(ed25519_seed);
        let classical = ed.sign(&classical_message(pq.alg, msg)).to_bytes();
        Ok(DualSignature {
            classical_ed25519: classical,
            pq_alg: pq.alg,
            pq: pq_sig,
        })
    }
}
