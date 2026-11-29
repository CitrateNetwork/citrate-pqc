//! # citrate-pqc
//!
//! The one post-quantum cryptography crate for the Citrate federation, built to
//! the federation crypto profile (citrate-federation
//! `.agentile/adrs/ADR-2026-11-27-nist-crypto-profile.md`).
//!
//! This first slice (L9-WP03) ships key establishment only: [`kem`], the X-Wing
//! hybrid KEM (ML-KEM-768 per FIPS 203 combined with X25519 per RFC 7748, as in
//! draft-connolly-cfrg-xwing-kem). Envelopes, signatures and legacy readers land
//! in later work packages.

mod error;

pub use error::PqcError;

pub mod kem;

#[cfg(feature = "hazmat")]
pub mod hazmat;
