---
created: 2026-11-29T17:05:00Z
branch: feat/v60-l9-wp04-envelope
author: Larry Klosowski
status: active
---

# citrate-pqc wire formats

Frozen formats (lane L9 section 3.1). A version byte is retired only by an ADR,
and every version keeps a read path. Golden objects written by the first
implementation live in `golden/` and must open with every later release
(`tests/envelope_tests.rs::golden_cpe1_v1_opens`,
`tests/sym_tests.rs::golden_cps1_v1_opens`). They are format fixtures; the
known-answer tests for the primitives use upstream vectors (`vectors/SOURCES.md`).

Standards: X-Wing (draft-connolly-cfrg-xwing-kem, ML-KEM-768 per FIPS 203 with
X25519 per RFC 7748), AES-256-GCM (SP 800-38D, 96-bit nonce, 128-bit tag),
HKDF-SHA-256 (RFC 5869, the SP 800-56C Rev. 2 two-step KDF).

## CPE-1: recipient-sealed object (`envelope`)

For objects sealed to an X-Wing public key: history files, backups, database
fields, anything that may be rewrapped to a new key generation.

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | `"CPE1"` |
| 4 | 1 | version `0x01` |
| 5 | 1 | KEM `0x01` = X-Wing-768 |
| 6 | 1 | AEAD `0x01` = AES-256-GCM |
| 7 | 1 | KDF `0x01` = HKDF-SHA-256 |
| 8 | 8 | domain magic |
| 16 | 1120 | X-Wing ciphertext |
| 1136 | 12 | DEK-wrap nonce |
| 1148 | 48 | wrapped DEK (32) and its tag (16) |
| 1196 | 12 | payload nonce |
| 1208 | n + 16 | payload ciphertext and tag |

Fixed overhead: 1224 bytes. Let `H` be bytes 0..16 and `A` the caller AAD.

Seal:
1. `(kem_ct, ss) = X-Wing.Encaps(pk)`.
2. `KEK = HKDF-SHA-256(salt = H, ikm = ss, info = domain.hkdf_info)`, 32 bytes.
3. `DEK` = 32 random bytes; `dek_nonce`, `nonce` = 12 random bytes each.
4. `wrapped = AES-256-GCM(KEK, dek_nonce, aad = H || A, DEK)`.
5. `payload = AES-256-GCM(DEK, nonce, aad = H || A, plaintext)`.

Open checks, in order: length at least 1224 (`InvalidLength`); identifier,
version and algorithm bytes (`UnsupportedVersion`); domain magic equals the
caller's domain (`Authentication`); decapsulate, derive the KEK, unwrap the DEK,
open the payload (`Authentication` on any tag failure). No plaintext is returned
on any failure.

Rewrap (key rotation): authenticate the payload with the old key, then replace
bytes 16..1196 with a fresh encapsulation to the new key wrapping the same DEK.
Bytes 0..16 and 1196.. are unchanged, so the payload is never re-encrypted.

Domains: every store or module defines its own `Domain { magic, hkdf_info }`.
The magic is written and authenticated (through `H` in both AADs and as the HKDF
salt); the label separates KEKs. An empty label is refused (`Policy`). Two
domains must differ in both fields.

Notes:
- The DEK is fresh per object, so the random payload nonce never repeats under
  one key in practice. A rewrap reuses the DEK only for the same payload
  ciphertext and never encrypts under it again.
- X-Wing binds `ct_X` and `pk_X` into `ss`, so the KEK is specific to this
  ciphertext and recipient.

## CPS-1: value under a long-lived symmetric key (`sym`)

For stores with one long-lived 32-byte key and a high write volume (relay
store, member daemon state). Replaces AES-256-GCM-SIV (not NIST approved).

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | `"CPS1"` |
| 4 | 1 | version `0x01` |
| 5 | 32 | salt |
| 37 | 12 | nonce |
| 49 | n + 16 | ciphertext and tag |

Fixed overhead: 65 bytes.

- `value_key = HKDF-SHA-256(salt = salt, ikm = SymKey, info = "citrate-pqc/cps1" || u64_be(len(A)) || A)`.
- `ct = AES-256-GCM(value_key, nonce, aad = "CPS1" || 0x01 || A, plaintext)`.

Each value has its own AES key from a fresh 256-bit salt, so the GCM limits
(nonce uniqueness, invocation count) apply per value, not per long-lived key.
The AAD length is encoded before the AAD, so AAD boundaries cannot shift.

## Errors

`InvalidLength`, `UnsupportedVersion(byte)` (0x00 when the 4-byte identifier
is wrong), `Authentication`, `Policy`, `Rng`. Errors carry no secret material.
