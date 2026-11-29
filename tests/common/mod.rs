//! Shared helpers for the integration tests: vector loading and a fixed-output
//! RNG that replays a vector's randomness through the public `CryptoRngCore` API.
#![allow(
    dead_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    missing_docs
)]

use rand_core::{CryptoRng, Error, RngCore};
use std::path::PathBuf;

/// Path of a vendored vector file (see `vectors/SOURCES.md`).
pub fn vector_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join(rel)
}

pub fn read_vector(rel: &str) -> String {
    std::fs::read_to_string(vector_path(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// Contents of a committed golden format fixture under `golden/`.
pub fn read_golden(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("golden")
        .join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read golden {rel}: {e}"))
}

pub fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s.trim()).unwrap_or_else(|e| panic!("bad hex {s:.16}: {e}"))
}

pub fn unhex_n<const N: usize>(s: &str) -> [u8; N] {
    let v = unhex(s);
    v.as_slice()
        .try_into()
        .unwrap_or_else(|_| panic!("want {N} bytes, got {}", v.len()))
}

/// Parse the CCTV `key = hex` block format: blank-line separated records.
pub fn kv_records(text: &str) -> Vec<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("bad line {line:.40}"));
        cur.push((k.trim().to_string(), v.trim().to_string()));
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn field<'a>(rec: &'a [(String, String)], key: &str) -> &'a str {
    rec.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("record has no {key}"))
}

/// Replays exactly the bytes it was built with, then fails. Used to feed a
/// vector's seed or eseed through `generate` / `encapsulate` unchanged.
pub struct FixedRng {
    bytes: Vec<u8>,
    pos: usize,
}

impl FixedRng {
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            pos: 0,
        }
    }
    pub fn exhausted(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest).expect("FixedRng exhausted");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        let end = self.pos + dest.len();
        if end > self.bytes.len() {
            return Err(Error::from(
                core::num::NonZeroU32::new(Error::CUSTOM_START).unwrap(),
            ));
        }
        dest.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}

impl CryptoRng for FixedRng {}

/// An RNG that always fails, to prove `PqcError::Rng` surfaces instead of a panic.
pub struct FailingRng;

impl RngCore for FailingRng {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, _dest: &mut [u8]) {
        panic!("FailingRng::fill_bytes must not be called by fallible APIs");
    }
    fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), Error> {
        Err(Error::from(
            core::num::NonZeroU32::new(Error::CUSTOM_START + 1).unwrap(),
        ))
    }
}

impl CryptoRng for FailingRng {}
