//! # citrate-pqc
//!
//! The one post-quantum cryptography crate for the Citrate federation, built to
//! the federation crypto profile (citrate-federation
//! `.agentile/adrs/ADR-2026-11-27-nist-crypto-profile.md`).
//!
//! - [`kem`] (L9-WP03): the X-Wing hybrid KEM (ML-KEM-768 per FIPS 203 combined
//!   with X25519 per RFC 7748, as in draft-connolly-cfrg-xwing-kem).
//! - [`envelope`] (L9-WP04): CPE-1, recipient-sealed objects (X-Wing,
//!   HKDF-SHA-256, AES-256-GCM).
//! - [`sym`] (L9-WP04): CPS-1, values under a long-lived symmetric key.
//!
//! - [`sig`] (L9-WP06): dual signatures, Ed25519 plus ML-DSA-65 or
//!   SLH-DSA-SHA2-128s, with a two-policy verifier (signing behind `sign`).
//!
//! - [`jws`] (CONSUMER-VERIFIERS, feature `jws`): the ML-DSA-65 half of the identity
//!   authority's dual-signed tokens, checked against a build-time pin; one call that also runs
//!   the caller's RS256 check, so no consumer has a classical-only path.
//!
//! - [`channel`] (L9-WP16, provisional): the PQ inner channel for machine
//!   links, sans-IO core (X-Wing handshake, AES-256-GCM frames, rekey).
//!
//! Legacy readers land in a later work package. Wire formats:
//! `docs/FORMATS.md`.

mod error;

pub use error::PqcError;

mod aead;
pub mod channel;
pub mod envelope;
#[cfg(feature = "jws")]
pub mod jws;
pub mod kem;
#[cfg(feature = "sig")]
pub mod release;
#[cfg(feature = "sig")]
pub mod sig;
pub mod sym;

#[cfg(feature = "hazmat")]
pub mod hazmat;
