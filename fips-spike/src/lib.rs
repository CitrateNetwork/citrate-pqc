//! L9-WP22 spike. No library code: `tests/fips_mode.rs` checks that a `fips` build of the TLS stack
//! Core ships reports FIPS mode, and records which key exchange groups it offers. This is build and
//! self-test evidence only. A "FIPS validated" claim needs the CMVP certificate for the exact module
//! version, platform and configuration (see the WP22 result), and none is made here.
#![forbid(unsafe_code)]
