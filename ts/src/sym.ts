// CPS-1, a value under a long-lived 32-byte symmetric key: the TypeScript twin of citrate-pqc
// `sym` (docs/FORMATS.md).
//
//   "CPS1" | 0x01 | salt (32) | nonce (12) | ct || tag
//   value_key = HKDF-SHA-256(salt, ikm = key, info = "citrate-pqc/cps1" || u64be(len aad) || aad)
//   ct        = AES-256-GCM(value_key, nonce, aad = "CPS1" || 0x01 || aad, plaintext)
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { PqcError } from "./xwing.ts";

export const MAGIC = Buffer.from("CPS1");
export const VERSION = 0x01;
const SALT_LEN = 32;
const NONCE_LEN = 12;
const TAG_LEN = 16;
const CT_OFFSET = 5 + SALT_LEN + NONCE_LEN; // 49
/** Length of a CPS-1 value with an empty plaintext. */
export const MIN_LEN = CT_OFFSET + TAG_LEN; // 65
const LABEL = Buffer.from("citrate-pqc/cps1");

function valueKey(key: Uint8Array, salt: Uint8Array, aad: Uint8Array): Buffer {
  if (key.length !== 32) throw new PqcError("InvalidLength", "CPS-1 key must be 32 bytes");
  const n = Buffer.alloc(8);
  n.writeBigUInt64BE(BigInt(aad.length));
  return Buffer.from(hkdfSync("sha256", key, salt, Buffer.concat([LABEL, n, aad]), 32));
}

/** Seal `pt` under `key`, bound to `aad`. */
export function sealValue(key: Uint8Array, aad: Uint8Array, pt: Uint8Array): Buffer {
  const salt = randomBytes(SALT_LEN);
  const nonce = randomBytes(NONCE_LEN);
  const head = Buffer.from([...MAGIC, VERSION]);
  const k = valueKey(key, salt, aad);
  try {
    const c = createCipheriv("aes-256-gcm", k, nonce, { authTagLength: TAG_LEN });
    c.setAAD(Buffer.concat([head, aad]));
    return Buffer.concat([head, salt, nonce, c.update(pt), c.final(), c.getAuthTag()]);
  } finally {
    k.fill(0);
  }
}

/** Open a CPS-1 value. Any mismatch of key, aad or bytes throws; no plaintext. */
export function openValue(key: Uint8Array, aad: Uint8Array, ct: Uint8Array): Buffer {
  if (ct.length < MIN_LEN) throw new PqcError("InvalidLength");
  if (!Buffer.from(ct.subarray(0, 4)).equals(MAGIC)) throw new PqcError("UnsupportedVersion", "not CPS-1");
  if (ct[4] !== VERSION) throw new PqcError("UnsupportedVersion");
  const k = valueKey(key, ct.subarray(5, 5 + SALT_LEN), aad);
  try {
    const d = createDecipheriv("aes-256-gcm", k, ct.subarray(5 + SALT_LEN, CT_OFFSET), { authTagLength: TAG_LEN });
    d.setAAD(Buffer.concat([ct.subarray(0, 5), aad]));
    d.setAuthTag(ct.subarray(ct.length - TAG_LEN));
    try {
      return Buffer.concat([d.update(ct.subarray(CT_OFFSET, ct.length - TAG_LEN)), d.final()]);
    } catch {
      throw new PqcError("Authentication");
    }
  } finally {
    k.fill(0);
  }
}
