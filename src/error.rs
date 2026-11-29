//! The single error type of the crate (interface frozen by the L9 lane file, 3.1).

use core::fmt;

/// Every fallible operation in the crate returns this error. Variants carry no
/// secret material, so an error is always safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcError {
    /// An input byte string does not have the one length the format allows.
    InvalidLength,
    /// Decapsulation could not run (reserved for formats that can detect it;
    /// X-Wing itself uses implicit rejection and never returns this).
    Decapsulation,
    /// An AEAD tag or other authenticator did not verify.
    Authentication,
    /// A version, algorithm or format byte this build does not know.
    UnsupportedVersion(u8),
    /// An input was refused by a named rule (for example a FIPS 203 key check).
    Policy(&'static str),
    /// The random number generator failed.
    Rng,
}

impl fmt::Display for PqcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PqcError::InvalidLength => f.write_str("invalid input length"),
            PqcError::Decapsulation => f.write_str("decapsulation failed"),
            PqcError::Authentication => f.write_str("authentication failed"),
            PqcError::UnsupportedVersion(b) => {
                write!(f, "unsupported version or algorithm 0x{b:02x}")
            }
            PqcError::Policy(why) => write!(f, "refused by policy: {why}"),
            PqcError::Rng => f.write_str("random number generator failure"),
        }
    }
}

impl std::error::Error for PqcError {}
