//! L9-WP05: chain storage formats frozen by vectors outside the chain.
//!
//! This crate has no library code. Its tests (`tests/chain_golden.rs`) open the
//! committed goldens under `../golden/chain/` with `citrate-storage` at the
//! federation manifest pin and with independent reference readers, and check
//! that the pinned crate still writes the recorded formats. It never changes a
//! chain file and nothing the node links depends on it.
#![forbid(unsafe_code)]
