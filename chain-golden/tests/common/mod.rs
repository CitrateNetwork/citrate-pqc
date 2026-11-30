//! Reference readers for the two chain storage formats, written from the format
//! description only (primitive crates, no citrate-storage code), plus golden
//! file helpers. Test code: never used to write production data.
#![allow(
    dead_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    missing_docs
)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use pqcrypto_kyber::kyber768;
use pqcrypto_traits::kem::{Ciphertext as _, SecretKey as _, SharedSecret as _};
use serde_json::Value;
use sha3::{Digest, Sha3_256, Sha3_512};
use std::path::PathBuf;

/// The federation manifest's [repos.citrate-chain].rev; the citrate-storage
/// dev-dependency in Cargo.toml is pinned to the same commit.
pub const CHAIN_REV: &str = "68434069de707e8454a1313a1f2e20ba449300f5";

pub fn golden_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("golden")
        .join("chain")
        .join(name)
}

pub fn read_golden(name: &str) -> Value {
    let p = golden_path(name);
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read golden {p:?}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse golden {p:?}: {e}"))
}

pub fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("valid hex")
}

pub fn unhex_n<const N: usize>(v: &Value) -> [u8; N] {
    unhex(v)
        .as_slice()
        .try_into()
        .expect("hex of the expected length")
}

/// A serde `Vec<u8>` / `[u8; N]` field (a JSON array of numbers).
pub fn bytes_field(v: &Value, field: &str) -> Vec<u8> {
    v[field]
        .as_array()
        .unwrap_or_else(|| panic!("{field} is a byte array"))
        .iter()
        .map(|b| u8::try_from(b.as_u64().expect("byte")).expect("byte < 256"))
        .collect()
}

// ---------------------------------------------------------------- at-rest v2

/// at-rest value v2: "QSSP" | 0x02 | 0x01 (AES-256-GCM) | nonce (12) | ct+tag.
/// Key: BLAKE3 derive_key("citrate-storage/at-rest/v1/cf/" + cf, master).
/// AAD: cf || 0x00 || record key.
pub fn at_rest_v2_open(
    master: &[u8; 32],
    cf: &str,
    record_key: &[u8],
    stored: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if stored.len() < 4 + 1 + 1 + 12 + 16 {
        return Err("short");
    }
    if &stored[..4] != b"QSSP" {
        return Err("magic");
    }
    if stored[4] != 0x02 || stored[5] != 0x01 {
        return Err("version or algorithm");
    }
    let subkey = blake3::derive_key(&format!("citrate-storage/at-rest/v1/cf/{cf}"), master);
    let cipher = Aes256Gcm::new(&subkey.into());
    let mut aad = cf.as_bytes().to_vec();
    aad.push(0x00);
    aad.extend_from_slice(record_key);
    cipher
        .decrypt(
            Nonce::from_slice(&stored[6..18]),
            Payload {
                msg: &stored[18..],
                aad: &aad,
            },
        )
        .map_err(|_| "authentication")
}

/// Key commitment in encryption.meta: BLAKE3 derive_key("citrate-storage/at-rest/v1/key-commitment", master).
pub fn at_rest_v2_commitment(master: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("citrate-storage/at-rest/v1/key-commitment", master)
}

// ------------------------------------------------------------------- QSSP v1

/// QSSP v1 `HybridKEM::decrypt` (Kyber-768 round 3 + X25519, SHA3 combiner,
/// AES-256-GCM), over the serde form of `EncryptedData`.
pub fn qssp_v1_decrypt(
    kyber_sk: &[u8],
    x25519_sk: &[u8; 32],
    security_level: u8,
    encrypted: &Value,
    aad: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let encap = &encrypted["encapsulation"];
    if encap["version"].as_u64() != Some(1) {
        return Err("version");
    }
    let pq_ct = bytes_field(encap, "pq_ciphertext");
    let eph: [u8; 32] = bytes_field(encap, "classical_public")
        .as_slice()
        .try_into()
        .map_err(|_| "eph len")?;
    let commitment: [u8; 32] = bytes_field(encap, "key_commitment")
        .as_slice()
        .try_into()
        .map_err(|_| "commit len")?;

    let sk = kyber768::SecretKey::from_bytes(kyber_sk).map_err(|_| "kyber sk")?;
    let ct = kyber768::Ciphertext::from_bytes(&pq_ct).map_err(|_| "kyber ct")?;
    let pq_ss = kyber768::decapsulate(&ct, &sk);
    let x_ss = x25519_dalek::StaticSecret::from(*x25519_sk)
        .diffie_hellman(&x25519_dalek::PublicKey::from(eph));

    let mut h = Sha3_512::new();
    h.update(b"QSSP-v1-hybrid-combine");
    h.update([security_level]);
    h.update((pq_ss.as_bytes().len() as u32).to_be_bytes());
    h.update(pq_ss.as_bytes());
    h.update((x_ss.as_bytes().len() as u32).to_be_bytes());
    h.update(x_ss.as_bytes());
    let digest = h.finalize();
    let mut ss = [0u8; 32];
    ss.copy_from_slice(&digest[..32]);

    let mut c = Sha3_256::new();
    c.update(b"QSSP-v1-key-commit");
    c.update(ss);
    c.update((pq_ct.len() as u32).to_be_bytes());
    c.update(&pq_ct);
    c.update((eph.len() as u32).to_be_bytes());
    c.update(eph);
    if <[u8; 32]>::from(c.finalize()) != commitment {
        return Err("key commitment");
    }

    let mut k = Sha3_256::new();
    k.update(b"QSSP-v1-derive-");
    k.update(b"QSSP-v1-encrypt");
    k.update(ss);
    let key: [u8; 32] = k.finalize().into();

    let mut full_aad = aad.to_vec();
    full_aad.extend_from_slice(&commitment);
    if <[u8; 32]>::from(Sha3_256::digest(&full_aad)).as_slice()
        != bytes_field(encrypted, "aad_hash").as_slice()
    {
        return Err("aad hash");
    }
    let nonce = bytes_field(encrypted, "nonce");
    if nonce.len() != 12 {
        return Err("nonce len");
    }
    Aes256Gcm::new(&key.into())
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &bytes_field(encrypted, "ciphertext"),
                aad: &full_aad,
            },
        )
        .map_err(|_| "authentication")
}
