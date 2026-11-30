//! L9-WP17: objects sealed by the TypeScript twin (`ts/`, node:crypto) open in this crate.
//! The goldens were written once by `ts/test/golden-gen.ts`; `ts/test/interop.test.ts` opens the
//! Rust goldens the other way. Never regenerate either.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

mod common;

use citrate_pqc::envelope::{self, Domain};
use citrate_pqc::kem;
use citrate_pqc::sym::{self, SymKey};
use citrate_pqc::PqcError;
use common::{read_golden, unhex, unhex_n};
use serde::Deserialize;

#[derive(Deserialize)]
struct TsCpe1 {
    format: String,
    sk_seed: String,
    pk: String,
    magic: String,
    hkdf_info: String,
    aad: String,
    plaintext: String,
    blob: String,
}

#[derive(Deserialize)]
struct TsCps1 {
    format: String,
    key: String,
    aad: String,
    plaintext: String,
    blob: String,
}

#[test]
fn ts_sealed_cpe1_opens_in_rust() {
    let g: TsCpe1 = serde_json::from_str(&read_golden("cpe1-ts-v1.json")).unwrap();
    assert_eq!(g.format, "CPE-1 v1");
    let (sk, pk) = kem::from_seed(&unhex_n(&g.sk_seed));
    assert_eq!(
        pk.as_bytes().as_slice(),
        unhex(&g.pk).as_slice(),
        "same X-Wing public key from the seed"
    );
    let info: &'static [u8] = Box::leak(unhex(&g.hkdf_info).into_boxed_slice());
    let d = Domain {
        magic: unhex_n(&g.magic),
        hkdf_info: info,
    };
    let blob = unhex(&g.blob);
    let pt = envelope::open(&sk, &d, &unhex(&g.aad), &blob).unwrap();
    assert_eq!(pt.as_slice(), unhex(&g.plaintext).as_slice());
    assert!(matches!(
        envelope::open(&sk, &d, b"other aad", &blob),
        Err(PqcError::Authentication)
    ));
}

#[test]
fn ts_sealed_cps1_opens_in_rust() {
    let g: TsCps1 = serde_json::from_str(&read_golden("cps1-ts-v1.json")).unwrap();
    assert_eq!(g.format, "CPS-1 v1");
    let k = SymKey::from_bytes(&unhex(&g.key)).unwrap();
    let pt = sym::open_value(&k, &unhex(&g.aad), &unhex(&g.blob)).unwrap();
    assert_eq!(pt.as_slice(), unhex(&g.plaintext).as_slice());
    assert!(matches!(
        sym::open_value(&k, b"other aad", &unhex(&g.blob)),
        Err(PqcError::Authentication)
    ));
}
