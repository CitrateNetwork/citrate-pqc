//! The ML-DSA-65 half of the identity authority's dual-signed tokens (feature `jws`).
//!
//! auth.citrate.ai signs every token twice over the same payload (citrate-identity
//! `docs/DUAL_SIGNED_TOKENS.md`): RS256 under an RSA-3072 key, which is the ordinary compact
//! `id_token`, and ML-DSA-65 (FIPS 204, pure, empty context), which travels detached as
//! `<protected>.<signature>` (token response member `citrate_pq_sig`, loopback query
//! `assertion_pq`, header `X-Citrate-PQ-Sig`). The ML-DSA-65 entry signs
//! `ASCII(protected || "." || payload)` with the compact token's own payload segment, as
//! RFC 7515 section 7.2.1 defines it for the general serialization.
//!
//! Citrate apps REQUIRE both halves (owner decisions 2026-12-08 round 3 item 5, round 6 item 1,
//! round 7 item 7) and PIN the authority's ML-DSA-65 public key in their build: TLS to `/jwks`
//! is classical, so the published key alone is not trusted. [`verify_dual_compact`] is the one
//! entry point. It checks the ML-DSA-65 entry against a [`PqPinSet`] and runs the caller's
//! RS256 verifier on the same compact token in the same call, and it returns the caller's
//! claims only when both pass. There is no classical-only path and no way to skip the pin:
//! an empty pin set cannot be built ([`JwsError::NotPinned`]).
//!
//! The pin is a build-time string, the same in every consumer (see [`PIN_ENV`]):
//!
//! ```text
//! <kid>:<base64url ML-DSA-65 public key, 1952 bytes>[,<kid>:<public key>]
//! ```
//!
//! At most [`MAX_PINS`] entries: the active key and, during a rotation window, the next one.
//! JOSE `alg` "ML-DSA-65" and key type "AKP" follow draft-ietf-cose-dilithium, not an RFC.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use core::fmt;
use serde_json::{Map, Value};

use crate::sig::{mldsa65_verify, PqSigAlg};

/// The build-time variable every consumer reads its pin from (Rust `option_env!`, a bundler
/// define, or a server environment variable set at build).
pub const PIN_ENV: &str = "CITRATE_IDENTITY_PQ_PIN";
/// The most keys a build pins: the active key plus one rotation successor.
pub const MAX_PINS: usize = 2;
/// The JOSE algorithm of the classical half.
pub const CLASSICAL_ALG: &str = "RS256";
/// The JOSE algorithm of the post-quantum half (draft-ietf-cose-dilithium).
pub const PQ_ALG: &str = "ML-DSA-65";
/// ML-DSA-65 public key length (FIPS 204).
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
/// ML-DSA-65 signature length (FIPS 204).
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// Header members a Citrate token never carries (key injection, unencoded payload, crit).
const FORBIDDEN_HEADER_MEMBERS: [&str; 7] = ["jwk", "jku", "x5u", "x5c", "crit", "b64", "zip"];
/// The only members the ML-DSA-65 protected header may carry.
const PQ_HEADER_MEMBERS: [&str; 3] = ["alg", "kid", "typ"];
/// Longest `kid` accepted in a pin or a header.
const MAX_KID_LEN: usize = 128;

/// Why a token or a pin was refused. Messages name the failing check, never key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwsError {
    /// The build carries no identity ML-DSA-65 pin: every token is refused.
    NotPinned,
    /// The pin string is malformed (the reason says which part).
    BadPin(&'static str),
    /// The token or its detached ML-DSA-65 entry is malformed (the reason says which part).
    Malformed(&'static str),
    /// The ML-DSA-65 entry names a key this build does not pin.
    UnpinnedKey,
    /// One or both signatures failed. Which one is not reported.
    Signature,
}

impl fmt::Display for JwsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JwsError::NotPinned => write!(
                f,
                "this build pins no identity ML-DSA-65 key ({PIN_ENV} was empty at build time); \
                 every identity token is refused"
            ),
            JwsError::BadPin(why) => write!(f, "the identity ML-DSA-65 pin is malformed: {why}"),
            JwsError::Malformed(why) => write!(f, "the identity token is malformed: {why}"),
            JwsError::UnpinnedKey => f.write_str(
                "the token's ML-DSA-65 key is not the identity key pinned in this build",
            ),
            JwsError::Signature => {
                f.write_str("the identity token does not verify under both RS256 and ML-DSA-65")
            }
        }
    }
}

impl std::error::Error for JwsError {}

/// One pinned identity ML-DSA-65 public key.
#[derive(Clone, PartialEq, Eq)]
pub struct PqPin {
    kid: String,
    public_key: Box<[u8; MLDSA65_PUBLIC_KEY_LEN]>,
}

impl PqPin {
    /// The key id the authority puts in the ML-DSA-65 header.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The pinned public key bytes.
    pub fn public_key(&self) -> &[u8] {
        self.public_key.as_slice()
    }
}

impl fmt::Debug for PqPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PqPin({:?}, {} bytes)", self.kid, MLDSA65_PUBLIC_KEY_LEN)
    }
}

/// The identity ML-DSA-65 keys a build trusts: one to [`MAX_PINS`], never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqPinSet {
    pins: Vec<PqPin>,
}

impl PqPinSet {
    /// Parses a pin string (`<kid>:<base64url key>[,<kid>:<base64url key>]`). An empty or
    /// all-whitespace string is [`JwsError::NotPinned`]; anything else that is not exactly that
    /// shape is [`JwsError::BadPin`].
    pub fn parse(spec: &str) -> Result<Self, JwsError> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Err(JwsError::NotPinned);
        }
        let mut pins: Vec<PqPin> = Vec::new();
        for entry in spec.split(',') {
            let entry = entry.trim();
            let (kid, key) = entry
                .split_once(':')
                .ok_or(JwsError::BadPin("an entry is not <kid>:<key>"))?;
            if !valid_kid(kid) {
                return Err(JwsError::BadPin(
                    "a kid is empty, too long or not printable ASCII",
                ));
            }
            let bytes = b64url(key).map_err(|_| JwsError::BadPin("a key is not base64url"))?;
            let public_key: Box<[u8; MLDSA65_PUBLIC_KEY_LEN]> = bytes
                .into_boxed_slice()
                .try_into()
                .map_err(|_| JwsError::BadPin("a key is not 1952 bytes (ML-DSA-65)"))?;
            if pins.iter().any(|p| p.kid == kid) {
                return Err(JwsError::BadPin("a kid is pinned twice"));
            }
            pins.push(PqPin {
                kid: kid.to_owned(),
                public_key,
            });
            if pins.len() > MAX_PINS {
                return Err(JwsError::BadPin("more than two keys are pinned"));
            }
        }
        Ok(PqPinSet { pins })
    }

    /// The pin set from a build-time value, as `option_env!(PIN_ENV)` gives it: absent or
    /// empty is [`JwsError::NotPinned`].
    pub fn from_build_value(value: Option<&str>) -> Result<Self, JwsError> {
        PqPinSet::parse(value.unwrap_or(""))
    }

    /// The pinned keys, in pin-string order.
    pub fn pins(&self) -> &[PqPin] {
        &self.pins
    }

    fn by_kid(&self, kid: &str) -> Option<&PqPin> {
        self.pins.iter().find(|p| p.kid == kid)
    }
}

/// What [`verify_dual_compact`] returns: the caller's verified claims and the key ids used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDual<T> {
    /// What the caller's RS256 verifier returned (its claims).
    pub claims: T,
    /// `kid` of the RS256 header.
    pub rsa_kid: String,
    /// `kid` of the ML-DSA-65 header (one of the pinned keys).
    pub pq_kid: String,
}

/// Verifies a Citrate dual-signed token: the compact RS256 token `compact` and its detached
/// ML-DSA-65 entry `pq_detached` (`<protected>.<signature>`).
///
/// The ML-DSA-65 entry must name a pinned key and verify over `protected || "." || payload`
/// with the compact token's payload segment; its header carries only `alg` ("ML-DSA-65"),
/// `kid` and `typ` (equal to the RS256 header's `typ`). The RS256 header must say "RS256" and
/// carry no `jwk`/`jku`/`x5u`/`x5c`/`crit`/`b64`/`zip`. `verify_rs256` is the caller's
/// classical check (signature under the authority's RSA-3072 JWKS key, then iss/aud/exp/nonce);
/// it receives exactly `compact` and runs whatever the ML-DSA-65 result, so the time taken
/// does not say which half failed. Its claims come back only when both halves pass; any
/// failure is a [`JwsError`] and the classical error text is dropped.
pub fn verify_dual_compact<T, E>(
    compact: &str,
    pq_detached: &str,
    pins: &PqPinSet,
    verify_rs256: impl FnOnce(&str) -> Result<T, E>,
) -> Result<VerifiedDual<T>, JwsError> {
    let mut parts = compact.split('.');
    let (Some(c_prot), Some(c_payload), Some(c_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwsError::Malformed("the token is not a compact JWS"));
    };
    let mut pq = pq_detached.split('.');
    let (Some(p_prot), Some(p_sig), None) = (pq.next(), pq.next(), pq.next()) else {
        return Err(JwsError::Malformed(
            "the ML-DSA-65 entry is not <protected>.<signature>",
        ));
    };
    b64url(c_payload).map_err(|_| JwsError::Malformed("the payload is not base64url"))?;
    if c_sig.is_empty() || b64url(c_sig).is_err() {
        return Err(JwsError::Malformed("the RS256 signature is not base64url"));
    }

    let h_rsa = header(c_prot, "the RS256 header is not a base64url JSON object")?;
    forbid_members(&h_rsa)?;
    if h_rsa.get("alg").and_then(Value::as_str) != Some(CLASSICAL_ALG) {
        return Err(JwsError::Malformed("the classical signature is not RS256"));
    }
    let rsa_kid = kid_of(&h_rsa)?;

    let h_pq = header(
        p_prot,
        "the ML-DSA-65 header is not a base64url JSON object",
    )?;
    if h_pq
        .keys()
        .any(|k| !PQ_HEADER_MEMBERS.contains(&k.as_str()))
    {
        return Err(JwsError::Malformed(
            "the ML-DSA-65 header carries a member other than alg, kid, typ",
        ));
    }
    if h_pq.get("alg").and_then(Value::as_str) != Some(PQ_ALG) {
        return Err(JwsError::Malformed("the second signature is not ML-DSA-65"));
    }
    if h_pq.get("typ") != h_rsa.get("typ") {
        return Err(JwsError::Malformed("the two signatures disagree on typ"));
    }
    let pq_kid = kid_of(&h_pq)?;
    let pin = pins.by_kid(&pq_kid).ok_or(JwsError::UnpinnedKey)?;
    let pq_sig = b64url(p_sig)
        .map_err(|_| JwsError::Malformed("the ML-DSA-65 signature is not base64url"))?;
    if pq_sig.len() != PqSigAlg::MlDsa65.signature_len() {
        return Err(JwsError::Malformed(
            "the ML-DSA-65 signature is not 3309 bytes",
        ));
    }

    // FIPS 204 ML-DSA.Verify, pure, empty context, over the ASCII signing input.
    let mut input = Vec::with_capacity(p_prot.len() + 1 + c_payload.len());
    input.extend_from_slice(p_prot.as_bytes());
    input.push(b'.');
    input.extend_from_slice(c_payload.as_bytes());
    let pq_ok = mldsa65_verify(pin.public_key(), &input, b"", &pq_sig);
    // Always run the classical check too, then decide on both.
    let classical = verify_rs256(compact);
    match (pq_ok, classical) {
        (true, Ok(claims)) => Ok(VerifiedDual {
            claims,
            rsa_kid,
            pq_kid,
        }),
        _ => Err(JwsError::Signature),
    }
}

/// The detached ML-DSA-65 entry (`<protected>.<signature>`) over the payload of the compact
/// RS256 token `compact`, as the identity authority's `pqCosignCompact` makes it: header
/// `{"alg":"ML-DSA-65","kid":<kid>,"typ":<the RS256 header's typ>}`, pure ML-DSA-65 with the
/// empty context. For tests and tooling (`sign` feature); the authority itself signs in TS.
#[cfg(feature = "sign")]
pub fn cosign_compact(
    compact: &str,
    kid: &str,
    key: &crate::sig::PqSigningKey,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<String, JwsError> {
    let mut parts = compact.split('.');
    let (Some(c_prot), Some(c_payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwsError::Malformed("the token is not a compact JWS"));
    };
    if !valid_kid(kid) {
        return Err(JwsError::Malformed("a header names no valid kid"));
    }
    let h_rsa = header(c_prot, "the RS256 header is not a base64url JSON object")?;
    if h_rsa.get("alg").and_then(Value::as_str) != Some(CLASSICAL_ALG) {
        return Err(JwsError::Malformed("the classical signature is not RS256"));
    }
    let mut h = Map::new();
    h.insert("alg".into(), Value::String(PQ_ALG.into()));
    h.insert("kid".into(), Value::String(kid.into()));
    if let Some(typ) = h_rsa.get("typ") {
        h.insert("typ".into(), typ.clone());
    }
    let prot = URL_SAFE_NO_PAD.encode(Value::Object(h).to_string());
    let input = format!("{prot}.{c_payload}");
    let sig = key
        .sign_mldsa65_ctx(input.as_bytes(), b"", rng)
        .map_err(|_| JwsError::Malformed("the key is not an ML-DSA-65 signing key"))?;
    Ok(format!("{prot}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

/// Strict base64url without padding: the canonical encoding only (no `=`, no non-zero
/// trailing bits, no characters outside the URL-safe alphabet).
fn b64url(s: &str) -> Result<Vec<u8>, ()> {
    let bytes = URL_SAFE_NO_PAD.decode(s).map_err(|_| ())?;
    // The engine already refuses non-canonical trailing bits; re-encoding makes the rule
    // explicit and independent of the engine's configuration.
    if URL_SAFE_NO_PAD.encode(&bytes) != s {
        return Err(());
    }
    Ok(bytes)
}

fn header(seg: &str, why: &'static str) -> Result<Map<String, Value>, JwsError> {
    let raw = b64url(seg).map_err(|_| JwsError::Malformed(why))?;
    match serde_json::from_slice::<Value>(&raw) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(JwsError::Malformed(why)),
    }
}

fn forbid_members(h: &Map<String, Value>) -> Result<(), JwsError> {
    if FORBIDDEN_HEADER_MEMBERS.iter().any(|m| h.contains_key(*m)) {
        return Err(JwsError::Malformed(
            "a header carries jwk, jku, x5u, x5c, crit, b64 or zip",
        ));
    }
    Ok(())
}

fn kid_of(h: &Map<String, Value>) -> Result<String, JwsError> {
    match h.get("kid").and_then(Value::as_str) {
        Some(k) if valid_kid(k) => Ok(k.to_owned()),
        _ => Err(JwsError::Malformed("a header names no valid kid")),
    }
}

fn valid_kid(kid: &str) -> bool {
    !kid.is_empty()
        && kid.len() <= MAX_KID_LEN
        && kid
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b',' && b != b':')
}
