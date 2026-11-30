// X-Wing hybrid KEM (ML-KEM-768 + X25519), the TypeScript twin of citrate-pqc `kem`
// (draft-connolly-cfrg-xwing-kem, the construction the Rust crate implements):
//
//   expand(seed)  = SHAKE-256(seed, 96) = d || z || sk_X
//   (pk_M, sk_M)  = ML-KEM-768.KeyGen_internal(d, z);  pk_X = X25519(sk_X, 9)
//   pk            = pk_M (1184) || pk_X (32)
//   ct            = ct_M (1088) || ct_X (32)
//   ss            = SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")
//
// Every primitive comes from node:crypto (OpenSSL 3.5 or later: Node 24.7+). ML-KEM key
// generation from the seed goes through the FIPS 203 seed form of a PKCS#8 key (RFC 9935 / the
// LAMPS ML-KEM key format), so no expanded secret key is built here.
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  decapsulate as mlkemDecapsulate,
  diffieHellman,
  encapsulate as mlkemEncapsulate,
  generateKeyPairSync,
  randomBytes,
  type KeyObject,
} from "node:crypto";

export const PUBLIC_KEY_LEN = 1216;
export const SECRET_KEY_LEN = 32;
export const CIPHERTEXT_LEN = 1120;
export const SHARED_SECRET_LEN = 32;
const MLKEM_EK_LEN = 1184;
const MLKEM_CT_LEN = 1088;
const LABEL = Buffer.from("5c2e2f2f5e5c", "hex"); // "\.//^\"

// DER prefixes: PKCS#8 ML-KEM-768 seed-only private key (seed [0] IMPLICIT OCTET STRING, 64
// bytes), SPKI ML-KEM-768 public key, PKCS#8 and SPKI X25519 (RFC 8410).
const MLKEM_PKCS8_SEED = Buffer.from("3054020100300b0609608648016503040402044280" + "40", "hex");
const MLKEM_SPKI = Buffer.from("308204b2300b0609608648016503040402038204a100", "hex");
const X25519_PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");
const X25519_SPKI = Buffer.from("302a300506032b656e032100", "hex");

export class PqcError extends Error {
  readonly kind: "InvalidLength" | "Authentication" | "UnsupportedVersion" | "Policy";
  constructor(kind: PqcError["kind"], message?: string) {
    super(message ?? kind);
    this.kind = kind;
    this.name = "PqcError";
  }
}

function len(b: Uint8Array, n: number, what: string): void {
  if (b.length !== n) throw new PqcError("InvalidLength", `${what}: ${b.length} bytes, want ${n}`);
}

/**
 * The raw public key bytes of `key`, from its SPKI DER (the prefix is checked), so the twin needs
 * no `raw-public` export format (not in every Node release that has ML-KEM).
 */
function rawPublic(key: KeyObject, prefix: Buffer, n: number): Buffer {
  const der = key.export({ format: "der", type: "spki" }) as Buffer;
  if (der.length !== prefix.length + n || !der.subarray(0, prefix.length).equals(prefix)) {
    throw new PqcError("InvalidLength", "unexpected public key encoding");
  }
  return Buffer.from(der.subarray(prefix.length));
}

interface Expanded {
  mlkem: KeyObject;
  xsk: KeyObject;
  pk: Buffer;
}

function expand(seed: Uint8Array): Expanded {
  len(seed, SECRET_KEY_LEN, "X-Wing seed");
  const e = createHash("shake256", { outputLength: 96 }).update(seed).digest();
  // Fresh allocations (not Buffer.concat, which may use the shared pool) so every copy of the
  // secret this module makes is wiped below.
  const mDer = Buffer.alloc(MLKEM_PKCS8_SEED.length + 64);
  MLKEM_PKCS8_SEED.copy(mDer);
  e.copy(mDer, MLKEM_PKCS8_SEED.length, 0, 64);
  const xDer = Buffer.alloc(X25519_PKCS8.length + 32);
  X25519_PKCS8.copy(xDer);
  e.copy(xDer, X25519_PKCS8.length, 64, 96);
  try {
    const mlkem = createPrivateKey({ key: mDer, format: "der", type: "pkcs8" });
    const xsk = createPrivateKey({ key: xDer, format: "der", type: "pkcs8" });
    const pkM = rawPublic(createPublicKey(mlkem), MLKEM_SPKI, MLKEM_EK_LEN);
    const pkX = rawPublic(createPublicKey(xsk), X25519_SPKI, 32);
    return { mlkem, xsk, pk: Buffer.concat([pkM, pkX]) };
  } finally {
    e.fill(0);
    mDer.fill(0);
    xDer.fill(0);
  }
}

/**
 * X25519(sk, pk) with no contributory check, like x25519-dalek in the Rust crate: OpenSSL refuses
 * an all-zero result (a low-order or equivalent point), and that case is the all-zero shared
 * secret here, so the combiner and the AEAD then fail exactly as in Rust. Any other error is
 * rethrown.
 */
function x25519(privateKey: KeyObject, publicKey: KeyObject): Buffer {
  try {
    return diffieHellman({ privateKey, publicKey });
  } catch (e) {
    if ((e as { code?: string }).code === "ERR_OSSL_FAILED_DURING_DERIVATION") return Buffer.alloc(32);
    throw e;
  }
}

function combine(ssM: Uint8Array, ssX: Uint8Array, ctX: Uint8Array, pkX: Uint8Array): Buffer {
  return createHash("sha3-256").update(ssM).update(ssX).update(ctX).update(pkX).update(LABEL).digest();
}

/** The X-Wing public key (1216 bytes) of a 32-byte secret seed. */
export function publicKeyFromSeed(seed: Uint8Array): Buffer {
  return expand(seed).pk;
}

/** A fresh secret seed and its public key. */
export function generate(): { seed: Buffer; publicKey: Buffer } {
  const seed = randomBytes(SECRET_KEY_LEN);
  return { seed, publicKey: publicKeyFromSeed(seed) };
}

function importPublic(pk: Uint8Array): { m: KeyObject; x: KeyObject; pkX: Buffer } {
  len(pk, PUBLIC_KEY_LEN, "X-Wing public key");
  const b = Buffer.from(pk);
  try {
    // node:crypto runs the FIPS 203 7.2 encapsulation key check on import.
    const m = createPublicKey({ key: Buffer.concat([MLKEM_SPKI, b.subarray(0, MLKEM_EK_LEN)]), format: "der", type: "spki" });
    const pkX = b.subarray(MLKEM_EK_LEN);
    const x = createPublicKey({ key: Buffer.concat([X25519_SPKI, pkX]), format: "der", type: "spki" });
    return { m, x, pkX };
  } catch {
    throw new PqcError("InvalidLength", "X-Wing public key does not parse");
  }
}

/** Encapsulate to `pk`: a 1120-byte ciphertext and a 32-byte shared secret (OS randomness). */
export function encapsulate(pk: Uint8Array): { ciphertext: Buffer; sharedSecret: Buffer } {
  const { m, x, pkX } = importPublic(pk);
  const { sharedKey: ssM, ciphertext: ctM } = mlkemEncapsulate(m) as { sharedKey: Buffer; ciphertext: Buffer };
  const eph = generateKeyPairSync("x25519");
  const ctX = rawPublic(eph.publicKey, X25519_SPKI, 32);
  const ssX = x25519(eph.privateKey, x);
  try {
    return { ciphertext: Buffer.concat([ctM, ctX]), sharedSecret: combine(ssM, ssX, ctX, pkX) };
  } finally {
    ssM.fill(0);
    ssX.fill(0);
  }
}

/** Decapsulate `ct` with the secret seed. Never fails on a modified ciphertext (implicit rejection). */
export function decapsulate(seed: Uint8Array, ct: Uint8Array): Buffer {
  len(ct, CIPHERTEXT_LEN, "X-Wing ciphertext");
  const { mlkem, xsk, pk } = expand(seed);
  const c = Buffer.from(ct);
  const ctX = c.subarray(MLKEM_CT_LEN);
  let xpub: KeyObject;
  try {
    xpub = createPublicKey({ key: Buffer.concat([X25519_SPKI, ctX]), format: "der", type: "spki" });
  } catch {
    throw new PqcError("InvalidLength", "X-Wing ciphertext does not parse");
  }
  const ssM = mlkemDecapsulate(mlkem, c.subarray(0, MLKEM_CT_LEN)) as Buffer;
  const ssX = x25519(xsk, xpub);
  try {
    return combine(ssM, ssX, ctX, pk.subarray(MLKEM_EK_LEN));
  } finally {
    ssM.fill(0);
    ssX.fill(0);
  }
}

