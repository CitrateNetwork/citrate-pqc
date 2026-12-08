//! `release-sign`: the release signing tool for P-RELEASE update signatures (L9-WP18 part 3c).
//! Release tooling only; it needs the `sign` feature and runs on the ceremony or release machine.
//!
//! ```text
//! cargo run --example release-sign --features sign -- keygen --alg ed25519|ml-dsa-65|x-wing|secp256k1 <new-seed-file>
//!     the key ceremony: a fresh CSPRNG seed written raw to a NEW owner-only file (never
//!     overwritten); prints PUBKEY=<hex> and PUBKEY_B64=<base64> for pinning. `x-wing` is a
//!     recovery (escrow) key, e.g. the KYC DEK recovery key (services hold only its public key).
//!     K3 (genesis PQAccounts, AUTH-HARDEN): `ml-dsa-65` also prints KECCAK256=<hex> (the
//!     PQAccount `signerHashes` / guardian entry); `secp256k1` (the HYBRID classical co-signer)
//!     prints the uncompressed SEC1 PUBKEY, its KECCAK256 and ADDRESS=0x<20 bytes>.
//! cargo run --example release-sign --features sign -- pubkey --alg <alg> <seed-file>
//!     re-derives the public key of an existing seed (check a pin against the offline seed)
//! cargo run --example release-sign --features sign -- update --version <v> --target <t> \
//!     --artifact <file> --ed-seed-file <file> --pq-seed-file <file>
//!     prints the feed entry's "pq" object: {"alg","ed25519","sig","sha512"}
//! cargo run --example release-sign --features sign -- catalog --name <components|store> \
//!     --file <catalog.json> --ed-seed-file <file> --pq-seed-file <file>
//!     prints the catalog's detached "pq" object: {"alg","ed25519","sig","sha512"}
//! ```
//! Seed files: a regular file (not a symlink), owner-only on Unix, exactly 32 bytes, non-zero.
//! Seeds stay in `Zeroizing` buffers and are never printed. Production keys come only from the
//! owner's ceremony.
#![allow(missing_docs)]

use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use base64::Engine;
use citrate_pqc::release::{self, UPDATE_ALG};
use citrate_pqc::sig::{self, DualPolicy, PqSigAlg, PqSigningKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};
use sha3::Keccak256;
use zeroize::Zeroizing;

const SEED_LEN: usize = 32;

/// Seed files rely on owner-only Unix modes; elsewhere (Windows ACLs) the tool refuses to run.
fn owner_only_platform() -> Result<(), String> {
    if cfg!(unix) {
        Ok(())
    } else {
        Err("seed files need owner-only Unix modes: run this tool on macOS or Linux".into())
    }
}

fn write_new_owner_only(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    owner_only_platform()?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| {
        format!(
            "the seed file cannot be created (never overwritten): {}",
            e.kind()
        )
    })?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        // A partial seed file would block a retry (and loading refuses it): remove it.
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(format!("the seed file cannot be written: {}", e.kind()));
    }
    Ok(())
}

fn read_seed_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    owner_only_platform()?;
    let link = std::fs::symlink_metadata(path)
        .map_err(|e| format!("{}: cannot be read: {}", path.display(), e.kind()))?;
    if !link.file_type().is_file() {
        return Err(format!("{}: must be a regular file", path.display()));
    }
    let mut f = std::fs::File::open(path)
        .map_err(|e| format!("{}: cannot be read: {}", path.display(), e.kind()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = f
            .metadata()
            .map_err(|e| format!("{}: cannot be read: {}", path.display(), e.kind()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "{}: must be owner-only (0600 or 0400)",
                path.display()
            ));
        }
    }
    let mut seed = Zeroizing::new(Vec::with_capacity(SEED_LEN + 1));
    f.by_ref()
        .take(SEED_LEN as u64 + 1)
        .read_to_end(&mut seed)
        .map_err(|e| format!("{}: cannot be read: {}", path.display(), e.kind()))?;
    if seed.len() != SEED_LEN || seed.iter().fold(0u8, |a, b| a | b) == 0 {
        return Err(format!(
            "{}: must hold exactly {SEED_LEN} non-zero bytes",
            path.display()
        ));
    }
    Ok(seed)
}

fn sha512_file(path: &Path) -> Result<[u8; 64], String> {
    let mut f = std::fs::File::open(path)
        .map_err(|e| format!("{}: cannot be read: {}", path.display(), e.kind()))?;
    let mut h = Sha512::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("{}: cannot be read: {}", path.display(), e.kind()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

fn flag<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
        .ok_or_else(|| format!("missing {name} <value>"))
}

/// keccak256 (Ethereum's, not SHA3-256) of a public key: the PQAccount `signerHashes` entry.
fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    sha3::Digest::update(&mut h, bytes);
    h.finalize().into()
}

/// The secp256k1 public key (uncompressed SEC1, 65 bytes) of a 32-byte scalar; `None` when
/// the bytes are not a valid scalar (zero or >= n).
fn secp256k1_public_key(seed: &[u8; SEED_LEN]) -> Option<Vec<u8>> {
    use k256::elliptic_curve::sec1::ToSec1Point;
    let sk = k256::SecretKey::from_slice(seed).ok()?;
    Some(sk.public_key().to_sec1_point(false).as_bytes().to_vec())
}

/// The Ethereum address of an uncompressed SEC1 secp256k1 public key.
fn eth_address(pk65: &[u8]) -> String {
    format!("0x{}", hex::encode(&keccak256(&pk65[1..])[12..]))
}

/// Prints PUBKEY, PUBKEY_B64 and, for the K3 algorithms, KECCAK256 (and ADDRESS for secp256k1).
fn print_public(alg: &str, pk: &[u8]) {
    println!("PUBKEY={}", hex::encode(pk));
    println!(
        "PUBKEY_B64={}",
        base64::engine::general_purpose::STANDARD.encode(pk)
    );
    if alg == "ml-dsa-65" || alg == "secp256k1" {
        println!("KECCAK256={}", hex::encode(keccak256(pk)));
    }
    if alg == "secp256k1" {
        println!("ADDRESS={}", eth_address(pk));
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let alg = flag(&args, "--alg")?;
            let out = args.last().filter(|a| !a.starts_with("--") && a.as_str() != alg);
            let out = Path::new(out.ok_or("usage: keygen --alg <alg> <new-seed-file>")?);
            let pk = match alg {
                "ed25519" => {
                    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
                    OsRng
                        .try_fill_bytes(seed.as_mut())
                        .map_err(|_| "the CSPRNG failed".to_string())?;
                    write_new_owner_only(out, seed.as_ref())?;
                    sig::ed25519_public_key(&seed).to_vec()
                }
                "ml-dsa-65" => {
                    let (key, pk) = PqSigningKey::generate(PqSigAlg::MlDsa65, &mut OsRng)
                        .map_err(|e| format!("keygen: {e:?}"))?;
                    write_new_owner_only(out, &key.export_seed())?;
                    pk
                }
                "x-wing" => {
                    // A recovery (escrow) key, e.g. the KYC DEK recovery key: X-Wing =
                    // ML-KEM-768 + X25519, 32-byte seed. Services hold only the public key.
                    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
                    OsRng
                        .try_fill_bytes(seed.as_mut())
                        .map_err(|_| "the CSPRNG failed".to_string())?;
                    write_new_owner_only(out, seed.as_ref())?;
                    citrate_pqc::kem::from_seed(&seed).1.as_bytes().to_vec()
                }
                "secp256k1" => {
                    // K3: the HYBRID co-signer of a genesis PQAccount. A CSPRNG scalar, drawn
                    // again in the (~2^-128) case that it is zero or not below the group order.
                    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
                    let pk = loop {
                        OsRng
                            .try_fill_bytes(seed.as_mut())
                            .map_err(|_| "the CSPRNG failed".to_string())?;
                        if let Some(pk) = secp256k1_public_key(&seed) {
                            break pk;
                        }
                    };
                    write_new_owner_only(out, seed.as_ref())?;
                    pk
                }
                other => {
                    return Err(format!(
                        "unknown --alg {other:?} (ed25519 | ml-dsa-65 | x-wing | secp256k1)"
                    ))
                }
            };
            eprintln!("seed written owner-only to {}; keep two offline copies", out.display());
            print_public(alg, &pk);
            Ok(())
        }
        Some("pubkey") => {
            // Re-derive the public key of an existing seed (to check a pin against the seed).
            let alg = flag(&args, "--alg")?;
            let seed = read_seed_file(Path::new(
                args.last()
                    .filter(|a| !a.starts_with("--") && a.as_str() != alg)
                    .ok_or("usage: pubkey --alg <alg> <seed-file>")?,
            ))?;
            let mut s32 = Zeroizing::new([0u8; SEED_LEN]);
            s32.copy_from_slice(&seed);
            let pk = match alg {
                "ed25519" => sig::ed25519_public_key(&s32).to_vec(),
                "ml-dsa-65" => {
                    PqSigningKey::from_seed(PqSigAlg::MlDsa65, &seed)
                        .map_err(|e| format!("the PQ seed is refused: {e:?}"))?
                        .1
                }
                "x-wing" => citrate_pqc::kem::from_seed(&s32).1.as_bytes().to_vec(),
                "secp256k1" => secp256k1_public_key(&s32)
                    .ok_or("the secp256k1 seed is not a valid scalar")?,
                other => {
                    return Err(format!(
                        "unknown --alg {other:?} (ed25519 | ml-dsa-65 | x-wing | secp256k1)"
                    ))
                }
            };
            print_public(alg, &pk);
            Ok(())
        }
        Some("update") => {
            let version = flag(&args, "--version")?;
            let target = flag(&args, "--target")?;
            let sha512 = sha512_file(Path::new(flag(&args, "--artifact")?))?;
            let ed = read_seed_file(Path::new(flag(&args, "--ed-seed-file")?))?;
            let mut ed_seed = Zeroizing::new([0u8; SEED_LEN]);
            ed_seed.copy_from_slice(&ed);
            let pq_seed = read_seed_file(Path::new(flag(&args, "--pq-seed-file")?))?;
            let (pq, pq_pk) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &pq_seed)
                .map_err(|e| format!("the PQ seed is refused: {e:?}"))?;
            let d = release::sign_update(&ed_seed, &pq, version, target, &sha512, &mut OsRng)
                .map_err(|e| format!("signing failed: {e:?}"))?;
            // Self-check before anything is published.
            let msg = release::update_message(version, target, &sha512)
                .map_err(|e| format!("message: {e:?}"))?;
            sig::verify_dual(
                DualPolicy::RequireBoth,
                &msg,
                &d,
                &sig::ed25519_public_key(&ed_seed),
                Some(&pq_pk),
            )
            .map_err(|_| "the new signature does not verify; nothing printed".to_string())?;
            let b64 = base64::engine::general_purpose::STANDARD;
            println!(
                "{{\"alg\":\"{UPDATE_ALG}\",\"ed25519\":\"{}\",\"sig\":\"{}\",\"sha512\":\"{}\"}}",
                b64.encode(d.classical_ed25519),
                b64.encode(&d.pq),
                hex::encode(sha512)
            );
            Ok(())
        }
        Some("catalog") => {
            let name = flag(&args, "--name")?;
            let sha512 = sha512_file(Path::new(flag(&args, "--file")?))?;
            let ed = read_seed_file(Path::new(flag(&args, "--ed-seed-file")?))?;
            let mut ed_seed = Zeroizing::new([0u8; SEED_LEN]);
            ed_seed.copy_from_slice(&ed);
            let pq_seed = read_seed_file(Path::new(flag(&args, "--pq-seed-file")?))?;
            let (pq, pq_pk) = PqSigningKey::from_seed(PqSigAlg::MlDsa65, &pq_seed)
                .map_err(|e| format!("the PQ seed is refused: {e:?}"))?;
            let d = release::sign_catalog(&ed_seed, &pq, name, &sha512, &mut OsRng)
                .map_err(|e| format!("signing failed: {e:?}"))?;
            let msg = release::catalog_message(name, &sha512)
                .map_err(|e| format!("message: {e:?}"))?;
            sig::verify_dual(
                DualPolicy::RequireBoth,
                &msg,
                &d,
                &sig::ed25519_public_key(&ed_seed),
                Some(&pq_pk),
            )
            .map_err(|_| "the new signature does not verify; nothing printed".to_string())?;
            let b64 = base64::engine::general_purpose::STANDARD;
            println!(
                "{{\"alg\":\"{UPDATE_ALG}\",\"ed25519\":\"{}\",\"sig\":\"{}\",\"sha512\":\"{}\"}}",
                b64.encode(d.classical_ed25519),
                b64.encode(&d.pq),
                hex::encode(sha512)
            );
            Ok(())
        }
        _ => Err("usage: release-sign keygen --alg <ed25519|ml-dsa-65|x-wing|secp256k1> <new-seed-file> | pubkey --alg <alg> <seed-file> | update --version <v> --target <t> --artifact <file> --ed-seed-file <f> --pq-seed-file <f> | catalog --name <n> --file <f> --ed-seed-file <f> --pq-seed-file <f>".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("release-sign: {e}");
            ExitCode::from(2)
        }
    }
}
