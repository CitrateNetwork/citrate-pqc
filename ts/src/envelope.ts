// CPE-1, the recipient-sealed object envelope: the TypeScript twin of citrate-pqc `envelope`
// (docs/FORMATS.md). Byte for byte the same format; objects sealed by either open in the other.
//
//   0     4     "CPE1"            16    1120  X-Wing ciphertext
//   4     1     version 0x01      1136  12    DEK-wrap nonce
//   5     1     kem  0x01 X-Wing  1148  48    wrapped DEK || tag
//   6     1     aead 0x01 AES-256-GCM  1196  12  payload nonce
//   7     1     kdf  0x01 HKDF-SHA-256 1208  n+16 payload || tag
//   8     8     domain magic
//
//   H = bytes 0..16; KEK = HKDF-SHA-256(salt = H, ikm = X-Wing ss, info = domain label)
//   both AES-256-GCM calls use AAD = H || caller aad
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { CIPHERTEXT_LEN, PqcError, decapsulate, encapsulate } from "./xwing.ts";

export const MAGIC = Buffer.from("CPE1");
export const VERSION = 0x01;
export const FIXED_HEADER_LEN = 16;
const KEM_CT_OFFSET = 16;
const DEK_NONCE_OFFSET = KEM_CT_OFFSET + CIPHERTEXT_LEN; // 1136
const WRAPPED_DEK_OFFSET = DEK_NONCE_OFFSET + 12; // 1148
export const PAYLOAD_NONCE_OFFSET = WRAPPED_DEK_OFFSET + 48; // 1196
const PAYLOAD_OFFSET = PAYLOAD_NONCE_OFFSET + 12; // 1208
const TAG_LEN = 16;
/** Length of a CPE-1 object with an empty payload. */
export const MIN_LEN = PAYLOAD_OFFSET + TAG_LEN; // 1224

/** A sealing domain: the 8-byte magic written into every object and the KEK's HKDF label. */
export interface Domain {
  magic: Uint8Array;
  hkdfInfo: Uint8Array;
}

function checkDomain(d: Domain): void {
  if (d.magic.length !== 8) throw new PqcError("Policy", "domain magic must be 8 bytes");
  if (d.hkdfInfo.length === 0) throw new PqcError("Policy", "empty domain label");
}

function header(d: Domain): Buffer {
  return Buffer.concat([MAGIC, Buffer.from([VERSION, 0x01, 0x01, 0x01]), Buffer.from(d.magic)]);
}

function kek(h: Uint8Array, ss: Uint8Array, d: Domain): Buffer {
  return Buffer.from(hkdfSync("sha256", ss, h, d.hkdfInfo, 32));
}

function gcmSeal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array): Buffer {
  const c = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LEN });
  c.setAAD(aad);
  return Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
}

function gcmOpen(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array): Buffer {
  if (ct.length < TAG_LEN) throw new PqcError("Authentication");
  const d = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LEN });
  d.setAAD(aad);
  d.setAuthTag(ct.subarray(ct.length - TAG_LEN));
  try {
    return Buffer.concat([d.update(ct.subarray(0, ct.length - TAG_LEN)), d.final()]);
  } catch {
    throw new PqcError("Authentication");
  }
}

/** Seal `pt` to the X-Wing public key `pk` in domain `d`, bound to `aad`. */
export function seal(pk: Uint8Array, d: Domain, aad: Uint8Array, pt: Uint8Array): Buffer {
  checkDomain(d);
  const h = header(d);
  const a = Buffer.concat([h, aad]);
  const { ciphertext, sharedSecret } = encapsulate(pk);
  const k = kek(h, sharedSecret, d);
  const dek = randomBytes(32);
  try {
    const dekNonce = randomBytes(12);
    const nonce = randomBytes(12);
    const wrapped = gcmSeal(k, dekNonce, a, dek);
    const payload = gcmSeal(dek, nonce, a, pt);
    return Buffer.concat([h, ciphertext, dekNonce, wrapped, nonce, payload]);
  } finally {
    sharedSecret.fill(0);
    k.fill(0);
    dek.fill(0);
  }
}

/** Parse and check the header; decapsulate and unwrap the DEK. The caller wipes the DEK. */
function unwrapDek(seed: Uint8Array, d: Domain, aad: Uint8Array, ct: Uint8Array): { dek: Buffer; a: Buffer } {
  checkDomain(d);
  if (ct.length < MIN_LEN) throw new PqcError("InvalidLength");
  if (!Buffer.from(ct.subarray(0, 4)).equals(MAGIC)) throw new PqcError("UnsupportedVersion", "not CPE-1");
  if (ct[4] !== VERSION || ct[5] !== 0x01 || ct[6] !== 0x01 || ct[7] !== 0x01) {
    throw new PqcError("UnsupportedVersion");
  }
  if (!Buffer.from(ct.subarray(8, 16)).equals(Buffer.from(d.magic))) throw new PqcError("Authentication");
  const h = ct.subarray(0, FIXED_HEADER_LEN);
  const a = Buffer.concat([h, aad]);
  const ss = decapsulate(seed, ct.subarray(KEM_CT_OFFSET, DEK_NONCE_OFFSET));
  const k = kek(h, ss, d);
  try {
    const dek = gcmOpen(k, ct.subarray(DEK_NONCE_OFFSET, WRAPPED_DEK_OFFSET), a, ct.subarray(WRAPPED_DEK_OFFSET, PAYLOAD_NONCE_OFFSET));
    if (dek.length !== 32) {
      dek.fill(0);
      throw new PqcError("Authentication");
    }
    return { dek, a };
  } finally {
    ss.fill(0);
    k.fill(0);
  }
}

/** Open a CPE-1 object with the recipient's X-Wing secret seed. Any mismatch throws; no plaintext. */
export function open(seed: Uint8Array, d: Domain, aad: Uint8Array, ct: Uint8Array): Buffer {
  const { dek, a } = unwrapDek(seed, d, aad, ct);
  try {
    return gcmOpen(dek, ct.subarray(PAYLOAD_NONCE_OFFSET, PAYLOAD_OFFSET), a, ct.subarray(PAYLOAD_OFFSET));
  } finally {
    dek.fill(0);
  }
}

/**
 * Move an object from `oldSeed` to the public key `newPk` without touching the payload: the
 * payload is authenticated first, then a fresh encapsulation wraps the same DEK. Bytes from
 * PAYLOAD_NONCE_OFFSET on are copied unchanged.
 */
export function rewrap(oldSeed: Uint8Array, newPk: Uint8Array, d: Domain, aad: Uint8Array, ct: Uint8Array): Buffer {
  const { dek, a } = unwrapDek(oldSeed, d, aad, ct);
  try {
    gcmOpen(dek, ct.subarray(PAYLOAD_NONCE_OFFSET, PAYLOAD_OFFSET), a, ct.subarray(PAYLOAD_OFFSET)).fill(0);
    const h = ct.subarray(0, FIXED_HEADER_LEN);
    const { ciphertext, sharedSecret } = encapsulate(newPk);
    const k = kek(h, sharedSecret, d);
    try {
      const dekNonce = randomBytes(12);
      const wrapped = gcmSeal(k, dekNonce, a, dek);
      return Buffer.concat([h, ciphertext, dekNonce, wrapped, ct.subarray(PAYLOAD_NONCE_OFFSET)]);
    } finally {
      sharedSecret.fill(0);
      k.fill(0);
    }
  } finally {
    dek.fill(0);
  }
}
