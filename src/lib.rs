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
//! Signatures and legacy readers land in later work packages. Wire formats:
//! `docs/FORMATS.md`.

mod error;

pub use error::PqcError;

mod aead;
pub mod envelope;
pub mod kem;
pub mod sym;

#[cfg(feature = "hazmat")]
pub mod hazmat;
