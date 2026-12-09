//! `release-sign`: the release signing tool for P-RELEASE update signatures (L9-WP18 part 3c).
//! Release tooling only; it needs the `sign` feature and runs on the ceremony or release machine.
//!
//! ```text
//! cargo run --example release-sign --features sign -- keygen --alg ed25519|ml-dsa-65|x-wing <new-seed-file>
//!     the key ceremony: a fresh CSPRNG seed written raw to a NEW owner-only file (never
//!     overwritten); prints PUBKEY=<hex> and PUBKEY_B64=<base64> for pinning. `x-wing` is a
//!     recovery (escrow) key, e.g. the KYC DEK recovery key (services hold only its public key)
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
                other => {
                    return Err(format!(
                        "unknown --alg {other:?} (ed25519 | ml-dsa-65 | x-wing)"
                    ))
                }
            };
            eprintln!("seed written owner-only to {}; keep two offline copies", out.display());
            println!("PUBKEY={}", hex::encode(&pk));
            println!(
                "PUBKEY_B64={}",
                base64::engine::general_purpose::STANDARD.encode(&pk)
            );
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
                other => {
                    return Err(format!(
                        "unknown --alg {other:?} (ed25519 | ml-dsa-65 | x-wing)"
                    ))
                }
            };
            println!("PUBKEY={}", hex::encode(&pk));
            println!(
                "PUBKEY_B64={}",
                base64::engine::general_purpose::STANDARD.encode(&pk)
            );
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
        _ => Err("usage: release-sign keygen --alg <ed25519|ml-dsa-65|x-wing> <new-seed-file> | pubkey --alg <alg> <seed-file> | update --version <v> --target <t> --artifact <file> --ed-seed-file <f> --pq-seed-file <f> | catalog --name <n> --file <f> --ed-seed-file <f> --pq-seed-file <f>".into()),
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
