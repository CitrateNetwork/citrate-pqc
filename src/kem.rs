//! X-Wing hybrid key encapsulation (profile P-KEM).
//!
//! X-Wing combines ML-KEM-768 (FIPS 203) with X25519 (RFC 7748), as specified in
//! draft-connolly-cfrg-xwing-kem (construction of draft 06 and later; the
//! vendored vectors come from the draft repository, see `vectors/SOURCES.md`):
//!
//! ```text
//! expand(seed)  = SHAKE-256(seed, 96 bytes) = d || z || sk_X
//! (pk_M, sk_M)  = ML-KEM-768.KeyGen_internal(d, z);  pk_X = X25519(sk_X, 9)
//! pk            = pk_M (1184) || pk_X (32)                        = 1216 bytes
//! Encaps(pk):     eseed = m (32) || ek_X (32) from the CSPRNG
//!                 ct_X = X25519(ek_X, 9);  ss_X = X25519(ek_X, pk_X)
//!                 (ss_M, ct_M) = ML-KEM-768.Encaps_internal(pk_M, m)
//!                 ct = ct_M (1088) || ct_X (32)                   = 1120 bytes
//! ss            = SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")
//! ```
//!
//! The secret key is the 32-byte seed; it is expanded on every decapsulation,
//! so no expanded ML-KEM key is ever stored and the FIPS 203 decapsulation key
//! check (7.3) is not needed. Public keys from outside pass the FIPS 203 7.2
//! encapsulation key check when they are parsed ([`HybridPublicKey::from_bytes`])
//! and again before every encapsulation. Decapsulation never fails: a modified
//! ciphertext yields an unrelated secret (ML-KEM implicit rejection, and `ct_X`
//! is hashed into the combiner).
//!
//! Secrets: [`HybridSecretKey`] and [`SharedSecret`] are `ZeroizeOnDrop`, their
//! `Debug` prints no bytes, and [`SharedSecret`] compares in constant time. Every
//! intermediate secret (expanded seed, ML-KEM secret key, ML-KEM and X25519
//! shared secrets, encapsulation randomness, combiner input) is held in a
//! zeroizing container and wiped before the function returns.
//!
//! Scope of the wipe: this crate wipes the buffers it owns. When a value is
//! handed to an upstream library (libcrux, x25519-dalek), that library receives
//! it by copy where its API takes arrays by value, and any copy or internal
//! state held inside the library is outside this crate's control.

use core::fmt;

use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use rand_core::CryptoRngCore;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::PqcError;

/// Length of an X-Wing public (encapsulation) key: ML-KEM-768 ek || X25519 pk.
pub const PUBLIC_KEY_LEN: usize = 1216;
/// Length of an X-Wing secret (decapsulation) key: the 32-byte seed.
pub const SECRET_KEY_LEN: usize = 32;
/// Length of an X-Wing ciphertext: ML-KEM-768 ciphertext || X25519 ephemeral pk.
pub const CIPHERTEXT_LEN: usize = 1120;
/// Length of the shared secret.
pub const SHARED_SECRET_LEN: usize = 32;

pub(crate) const MLKEM_EK_LEN: usize = 1184;
pub(crate) const MLKEM_CT_LEN: usize = 1088;
const X25519_LEN: usize = 32;
const ESEED_LEN: usize = 64;

/// The X-Wing label `\.//^\` (hex 5c2e2f2f5e5c), hashed last in the combiner.
const XWING_LABEL: [u8; 6] = *b"\\.//^\\";

/// Key establishment algorithm identifiers used in Citrate formats (frozen).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KemAlg {
    /// X-Wing (ML-KEM-768 + X25519). The only algorithm new formats write.
    XWing768 = 0x01,
    /// ML-KEM-768 alone: read-only, for the Core envelope v1 legacy reader.
    MlKem768 = 0x02,
}

impl TryFrom<u8> for KemAlg {
    type Error = PqcError;

    fn try_from(b: u8) -> Result<Self, PqcError> {
        match b {
            0x01 => Ok(KemAlg::XWing768),
            0x02 => Ok(KemAlg::MlKem768),
            other => Err(PqcError::UnsupportedVersion(other)),
        }
    }
}

/// An X-Wing public key: ML-KEM-768 encapsulation key (1184) || X25519 public key (32).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPublicKey([u8; PUBLIC_KEY_LEN]);

impl HybridPublicKey {
    /// Parses a public key. The length must be exactly [`PUBLIC_KEY_LEN`]
    /// ([`PqcError::InvalidLength`] otherwise) and the ML-KEM-768 part must pass
    /// the FIPS 203 7.2 modulus check ([`PqcError::Policy`] otherwise).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let arr: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| PqcError::InvalidLength)?;
        let pk = HybridPublicKey(arr);
        if !mlkem768::validate_public_key(&pk.mlkem_part()) {
            return Err(PqcError::Policy(EK_CHECK));
        }
        Ok(pk)
    }

    /// The 1216 key bytes.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    fn mlkem_part(&self) -> MlKem768PublicKey {
        let (m, _) = split_array::<PUBLIC_KEY_LEN, MLKEM_EK_LEN, X25519_LEN>(&self.0);
        MlKem768PublicKey::from(m)
    }

    fn x25519_part(&self) -> [u8; X25519_LEN] {
        let (_, x) = split_array::<PUBLIC_KEY_LEN, MLKEM_EK_LEN, X25519_LEN>(&self.0);
        x
    }
}

impl fmt::Debug for HybridPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A short fingerprint: enough to tell keys apart in logs.
        let fp = libcrux_sha3::sha256(&self.0);
        write!(f, "HybridPublicKey(sha3-256:")?;
        for b in fp.iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

impl TryFrom<&[u8]> for HybridPublicKey {
    type Error = PqcError;
    fn try_from(bytes: &[u8]) -> Result<Self, PqcError> {
        Self::from_bytes(bytes)
    }
}

const EK_CHECK: &str = "ML-KEM-768 encapsulation key fails the FIPS 203 7.2 modulus check";

/// An X-Wing secret key: the 32-byte seed. Wiped on drop; `Debug` is redacted.
/// There is deliberately no public `zeroize()`: a wiped key would still be a
/// usable (all-zero, publicly known) key, so the wipe happens only on drop.
pub struct HybridSecretKey {
    seed: [u8; SECRET_KEY_LEN],
}

impl HybridSecretKey {
    /// Parses a stored secret key (the seed). Any length other than
    /// [`SECRET_KEY_LEN`] is [`PqcError::InvalidLength`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() != SECRET_KEY_LEN {
            return Err(PqcError::InvalidLength);
        }
        let mut seed = [0u8; SECRET_KEY_LEN];
        seed.copy_from_slice(bytes);
        Ok(HybridSecretKey { seed })
    }

    /// The seed bytes, for sealing the key into a key store. Handle the result
    /// as secret: never log it, and keep any copy in a zeroizing container.
    #[must_use]
    pub fn as_seed_bytes(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.seed
    }

    /// Re-derives the public key from the seed.
    pub fn public_key(&self) -> HybridPublicKey {
        expand(&self.seed).public_key()
    }
}

impl Drop for HybridSecretKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for HybridSecretKey {}

impl fmt::Debug for HybridSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridSecretKey(<redacted>)")
    }
}

/// An X-Wing ciphertext: ML-KEM-768 ciphertext (1088) || X25519 ephemeral key (32).
#[derive(Clone, PartialEq, Eq)]
pub struct KemCiphertext([u8; CIPHERTEXT_LEN]);

impl KemCiphertext {
    /// Parses a ciphertext. Any length other than [`CIPHERTEXT_LEN`] is
    /// [`PqcError::InvalidLength`]; every 1120-byte string is accepted (X-Wing
    /// decapsulation is total).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let arr: [u8; CIPHERTEXT_LEN] = bytes.try_into().map_err(|_| PqcError::InvalidLength)?;
        Ok(KemCiphertext(arr))
    }

    /// The 1120 ciphertext bytes.
    pub fn as_bytes(&self) -> &[u8; CIPHERTEXT_LEN] {
        &self.0
    }
}

impl fmt::Debug for KemCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fp = libcrux_sha3::sha256(&self.0);
        write!(f, "KemCiphertext(sha3-256:")?;
        for b in fp.iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

impl TryFrom<&[u8]> for KemCiphertext {
    type Error = PqcError;
    fn try_from(bytes: &[u8]) -> Result<Self, PqcError> {
        Self::from_bytes(bytes)
    }
}

/// The 32-byte X-Wing shared secret. Wiped on drop, compared in constant time,
/// `Debug` redacted. Feed it to a KDF; never use it directly as a key for more
/// than one purpose.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; SHARED_SECRET_LEN]);

impl SharedSecret {
    /// The secret bytes.
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }
}

impl ConstantTimeEq for SharedSecret {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0[..].ct_eq(&other.0[..])
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SharedSecret {}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

/// Generates a fresh key pair from 32 bytes of the given CSPRNG.
///
/// The signature is frozen by the lane interface, so an RNG failure follows
/// `RngCore::fill_bytes` (the OS RNG panics). Use [`try_generate`] where an RNG
/// failure must be an error.
pub fn generate(rng: &mut impl CryptoRngCore) -> (HybridSecretKey, HybridPublicKey) {
    let mut seed = Zeroizing::new([0u8; SECRET_KEY_LEN]);
    rng.fill_bytes(seed.as_mut());
    from_seed(&seed)
}

/// [`generate`], returning [`PqcError::Rng`] when the RNG fails.
pub fn try_generate(
    rng: &mut impl CryptoRngCore,
) -> Result<(HybridSecretKey, HybridPublicKey), PqcError> {
    let mut seed = Zeroizing::new([0u8; SECRET_KEY_LEN]);
    rng.try_fill_bytes(seed.as_mut())
        .map_err(|_| PqcError::Rng)?;
    Ok(from_seed(&seed))
}

/// Derives the key pair for a 32-byte seed (X-Wing `GenerateKeyPairDerand`).
/// The seed IS the secret key: it must come from a CSPRNG (or from a key store
/// that got it from one). A low-entropy or derived-from-a-password seed gives
/// a guessable key; use [`generate`] or [`try_generate`] for new keys.
pub fn from_seed(seed: &[u8; SECRET_KEY_LEN]) -> (HybridSecretKey, HybridPublicKey) {
    let pk = expand(seed).public_key();
    (HybridSecretKey { seed: *seed }, pk)
}

/// Encapsulates a fresh shared secret to `pk`, drawing the 64-byte X-Wing
/// `eseed` from the CSPRNG. Fails only on RNG failure ([`PqcError::Rng`]) or a
/// public key that fails the FIPS 203 7.2 check ([`PqcError::Policy`]).
pub fn encapsulate(
    pk: &HybridPublicKey,
    rng: &mut impl CryptoRngCore,
) -> Result<(KemCiphertext, SharedSecret), PqcError> {
    let mut eseed = Zeroizing::new([0u8; ESEED_LEN]);
    rng.try_fill_bytes(eseed.as_mut())
        .map_err(|_| PqcError::Rng)?;
    encapsulate_derand(pk, &eseed)
}

/// Decapsulates `ct` with `sk`. Total: every ciphertext yields a 32-byte secret;
/// a modified ciphertext yields an unrelated one (implicit rejection).
pub fn decapsulate(sk: &HybridSecretKey, ct: &KemCiphertext) -> Result<SharedSecret, PqcError> {
    let ex = expand(&sk.seed);
    let (ct_m, ct_x) = split_array::<CIPHERTEXT_LEN, MLKEM_CT_LEN, X25519_LEN>(&ct.0);
    let ss_m = Zeroizing::new(mlkem768::decapsulate(
        &ex.sk_m.0,
        &MlKem768Ciphertext::from(ct_m),
    ));
    let ss_x = ex.sk_x.diffie_hellman(&XPublicKey::from(ct_x));
    Ok(combiner(&ss_m, ss_x.as_bytes(), &ct_x, ex.pk_x.as_bytes()))
}

/// X-Wing `EncapsulateDerand`. Crate-internal; exposed only through `hazmat`.
pub(crate) fn encapsulate_derand(
    pk: &HybridPublicKey,
    eseed: &[u8; ESEED_LEN],
) -> Result<(KemCiphertext, SharedSecret), PqcError> {
    let pk_m = pk.mlkem_part();
    // Defence in depth: a HybridPublicKey is checked when parsed, but the
    // check is cheap next to encapsulation and keeps this path self-contained.
    if !mlkem768::validate_public_key(&pk_m) {
        return Err(PqcError::Policy(EK_CHECK));
    }
    let pk_x = pk.x25519_part();

    // Copy the two secret halves straight into zeroizing buffers (no
    // intermediate arrays; `split_array` is for public data only).
    let mut m = Zeroizing::new([0u8; 32]);
    let mut ek_x_bytes = Zeroizing::new([0u8; X25519_LEN]);
    m.copy_from_slice(&eseed[..32]);
    ek_x_bytes.copy_from_slice(&eseed[32..]);
    let ek_x = StaticSecret::from(*ek_x_bytes);
    let ct_x = XPublicKey::from(&ek_x);
    let ss_x = ek_x.diffie_hellman(&XPublicKey::from(pk_x));
    let (ct_m, ss_m) = mlkem768::encapsulate(&pk_m, *m);
    let ss_m = Zeroizing::new(ss_m);

    let ss = combiner(&ss_m, ss_x.as_bytes(), ct_x.as_bytes(), &pk_x);
    let mut ct = [0u8; CIPHERTEXT_LEN];
    {
        let (head, tail) = ct.split_at_mut(MLKEM_CT_LEN);
        head.copy_from_slice(ct_m.as_slice());
        tail.copy_from_slice(ct_x.as_bytes());
    }
    Ok((KemCiphertext(ct), ss))
}

/// ML-KEM-768 secret key, wiped on drop. libcrux's key type does not zeroize
/// itself, so the drop wipes its bytes in place (through libcrux's
/// `IndexMut<RangeFrom<usize>>`, with `zeroize`'s volatile writes) and never
/// moves or copies the key.
pub(crate) struct MlKemSecret(pub(crate) MlKem768PrivateKey);

impl MlKemSecret {
    /// Wipes the key bytes in place.
    pub(crate) fn wipe(&mut self) {
        self.0[0..].zeroize();
    }
}

impl Drop for MlKemSecret {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// The expanded X-Wing secret key; lives only for one operation.
pub(crate) struct Expanded {
    pub(crate) sk_m: MlKemSecret,
    pub(crate) pk_m: MlKem768PublicKey,
    pub(crate) sk_x: StaticSecret,
    pub(crate) pk_x: XPublicKey,
}

impl Expanded {
    fn public_key(&self) -> HybridPublicKey {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        let (head, tail) = out.split_at_mut(MLKEM_EK_LEN);
        head.copy_from_slice(self.pk_m.as_slice());
        tail.copy_from_slice(self.pk_x.as_bytes());
        HybridPublicKey(out)
    }
}

/// X-Wing `expandDecapsulationKey`: SHAKE-256(seed) -> d || z || sk_X.
pub(crate) fn expand(seed: &[u8; SECRET_KEY_LEN]) -> Expanded {
    let mut expanded = Zeroizing::new([0u8; 96]);
    libcrux_sha3::shake256_ema(expanded.as_mut(), seed);
    let mut dz = Zeroizing::new([0u8; 64]);
    let mut sk_x_bytes = Zeroizing::new([0u8; X25519_LEN]);
    {
        let (a, b) = expanded.split_at(64);
        dz.copy_from_slice(a);
        sk_x_bytes.copy_from_slice(b);
    }
    let (sk_m, pk_m) = mlkem768::generate_key_pair(*dz).into_parts();
    let sk_x = StaticSecret::from(*sk_x_bytes);
    let pk_x = XPublicKey::from(&sk_x);
    Expanded {
        sk_m: MlKemSecret(sk_m),
        pk_m,
        sk_x,
        pk_x,
    }
}

/// X-Wing combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || label).
fn combiner(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; X25519_LEN],
    pk_x: &[u8; X25519_LEN],
) -> SharedSecret {
    let mut input = Zeroizing::new([0u8; 32 + 32 + X25519_LEN + X25519_LEN + 6]);
    {
        let buf = input.as_mut_slice();
        let (a, rest) = buf.split_at_mut(32);
        let (b, rest) = rest.split_at_mut(32);
        let (c, rest) = rest.split_at_mut(X25519_LEN);
        let (d, e) = rest.split_at_mut(X25519_LEN);
        a.copy_from_slice(ss_m);
        b.copy_from_slice(ss_x);
        c.copy_from_slice(ct_x);
        d.copy_from_slice(pk_x);
        e.copy_from_slice(&XWING_LABEL);
    }
    let mut out = SharedSecret([0u8; SHARED_SECRET_LEN]);
    libcrux_sha3::sha256_ema(&mut out.0, input.as_slice());
    out
}

/// Splits a fixed array into two fixed arrays. `A + B == N` is checked at
/// compile time, so the split cannot panic. For public data only: it returns
/// plain arrays, which are not zeroized.
pub(crate) fn split_array<const N: usize, const A: usize, const B: usize>(
    src: &[u8; N],
) -> ([u8; A], [u8; B]) {
    const { assert!(A + B == N) };
    let mut a = [0u8; A];
    let mut b = [0u8; B];
    let (x, y) = src.split_at(A);
    a.copy_from_slice(x);
    b.copy_from_slice(y);
    (a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem_secret_wipe_clears_the_key_in_place() {
        let ex = expand(&[0x42u8; SECRET_KEY_LEN]);
        let mut sk = ex.sk_m;
        assert!(sk.0.as_slice().iter().any(|b| *b != 0));
        sk.wipe();
        assert!(sk.0.as_slice().iter().all(|b| *b == 0));
    }
}
