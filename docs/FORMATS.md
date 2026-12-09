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

Properties and limits of CPE-1 v1 (decided 2026-11-29 for v1: documented, no key
commitment field; a committing variant would be a new version byte):
- AES-256-GCM is not key-committing. A party who knows a DEK can build a
  different DEK and wrap under which the same payload bytes decrypt to other
  content, and `rewrap` keeps payload bytes identical by design. So equal payload
  bytes never mean equal content: do not content-address, deduplicate or hash
  for audit on CPE-1 payload bytes; hash the opened plaintext instead.
- `rewrap` does not revoke anyone who still holds the old secret key and a copy
  of the old object; it only stops the old key opening the new object.
- CPE-1 does not authenticate the sender: anyone with the recipient's public
  key can seal. Integrity is "unchanged since sealed by someone", not "sealed by
  X". Pair it with a signature where origin matters.
- There is no key-id or generation field; stores that rotate keys record the
  generation themselves (for example in the caller AAD).
- The DEK is fresh per object, so the random payload nonce never repeats under
  one key in practice. A rewrap reuses the DEK only for the same payload
  ciphertext and never encrypts under it again.
- The X-Wing shared secret depends on the full KEM ciphertext and the
  recipient's key (ML-KEM's K binds the ciphertext and H(ek); the combiner
  hashes ct_X and pk_X), so the KEK is specific to this ciphertext and recipient.
- Domain uniqueness is a rule for consumers, not checked by this crate: each
  consumer keeps its domains in one place (for Core, `pqc_seal.rs`, L9-WP14)
  with a test that no two share a magic or a label.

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
This assumes a working CSPRNG: CPS-1 is not nonce-misuse resistant. If the RNG
repeats a salt, the value key and nonce repeat together.
The AAD length is encoded before the AAD, so AAD boundaries cannot shift.

## Errors

`InvalidLength`, `UnsupportedVersion(byte)` (0x00 when the 4-byte identifier
is wrong; version 0x00 is never assigned, so the value is unambiguous), `Authentication`, `Policy`, `Rng`. Errors carry no secret material.

## Dual signatures (`sig`, L9-WP06)

A `DualSignature` is an Ed25519 signature and one PQ signature over the same
message. Algorithm codes (frozen): `0x01` ML-DSA-65 (FIPS 204), `0x02`
SLH-DSA-SHA2-128s (FIPS 205). Both PQ algorithms are used in pure mode through
the external interface, with context `ctx = "citrate-pqc/dual-sig/v1"`.

| Half | Signs | Size |
|---|---|---|
| PQ | `msg`, with `ctx` | ML-DSA-65 3309 bytes (pk 1952); SLH-DSA-SHA2-128s 7856 bytes (pk 32) |
| Ed25519 | `"citrate-pqc/dual-sig/v1" || 0x00 || alg || msg` | 64 bytes (pk 32), strict verification |

The Ed25519 half signs the algorithm byte, so a signature cannot be relabelled
to another PQ algorithm, and the context keeps both halves apart from any other
use of the same keys. There is no wire encoding for the pair in this crate: each
consumer (updater feed, component catalog, store catalog, capsules; WP18) stores
the three fields in its own format.

Policies (`verify_dual`), with no "either" mode:

- `RequireBoth`: needs a pinned PQ key of the signature's algorithm; the Ed25519
  half must verify (`Authentication` otherwise) and the PQ half must be present
  and verify (`Policy("pq signature required")` otherwise).
- `ClassicalOnly`: Ed25519 only, the PQ field is ignored. Refused (`Policy`) when
  a PQ key is pinned, so a verifier that has a pin cannot be downgraded.

Signing and key generation are behind the `sign` feature (release tooling). A PQ
signing key is kept as its seed (ML-DSA-65: the 32-byte key-generation seed;
SLH-DSA-SHA2-128s: `sk_seed || sk_prf || pk_seed`) and expanded per signature.
ML-DSA signing is hedged (32 fresh random bytes per signature); SLH-DSA signing
uses 16 fresh random bytes as `opt_rand`.

## Dual-signed identity tokens (`jws`, CONSUMER-VERIFIERS)

The identity authority (auth.citrate.ai, citrate-identity `docs/DUAL_SIGNED_TOKENS.md`) signs
every token twice over the same payload. This crate reads only the ML-DSA-65 half and runs the
caller's RS256 check in the same call (`jws::verify_dual_compact`; TS twin `ts/src/jws.ts`
`verifyDualCompact`, which also does RS256 itself with node:crypto).

| Half | Where | Signs | Header |
|---|---|---|---|
| RS256, RSA >= 3072 bits | the compact `id_token` (or `assertion`) | `protected || "." || payload` | `alg` "RS256", `kid`, `typ`; never `jwk`/`jku`/`x5u`/`x5c`/`crit`/`b64`/`zip` |
| ML-DSA-65 (FIPS 204, pure, `ctx` empty) | detached `<protected>.<signature>`: `citrate_pq_sig`, `assertion_pq`, `X-Citrate-PQ-Sig` | `protected || "." || payload` with the compact token's payload segment | exactly `alg` "ML-DSA-65", `kid`, and `typ` equal to the RS256 `typ` |

Every segment is canonical unpadded base64url. The ML-DSA-65 signature is 3309 bytes.

Pin (build time, variable `CITRATE_IDENTITY_PQ_PIN`, the same in every consumer):
`<kid>:<base64url 1952-byte public key>[,<kid>:<key>]`, at most two entries (active key plus
one rotation successor). The ML-DSA-65 key is taken only from the pin, never from `/jwks`. An
empty or absent pin is `NotPinned` and every token is refused; there is no classical-only path.
JOSE `alg` "ML-DSA-65" and `kty` "AKP" follow draft-ietf-cose-dilithium (not an RFC yet).

Golden: `golden/jws-dual-v1.json`, signed once with node:crypto (OpenSSL 3.5), verified by both
implementations.

## PQ inner channel `/citrate/pq-inner/1.0.0` (`channel`, L9-WP16, provisional)

Runs inside a classical channel (libp2p Noise XX, WireGuard, WARP) and adds
X-Wing key establishment, so traffic recorded today cannot be decrypted later
with a quantum computer. The X-Wing exchange is unauthenticated, so every
binding states how the peers are authenticated (`LinkAuth`, required): by the
outer channel (it authenticated both peer ids), or by a 32-byte pairing secret
both sides hold from an out-of-band step, mixed into every key. A link nobody
has authenticated yet (pairing) must use the pairing secret; with
`OuterChannel` there, a machine in the middle reads everything.

| Message | Bytes |
|---|---|
| msg1, dialer to listener | `"CPQ1"` \| `0x01` \| ephemeral X-Wing public key (1216) = 1221 |
| msg2, listener to dialer | `"CPQ1"` \| `0x02` \| X-Wing ciphertext (1120) = 1125 |
| frame | length (u32 BE, ciphertext + tag, 16 ..= 65552) \| AES-256-GCM ciphertext \| tag |

- `T = SHA-256("citrate pq-inner v1 transcript" || msg1 || msg2)`.
- Per direction (`0x01` dialer to listener, `0x02` listener to dialer):
  `k = HKDF-SHA-256(salt = T, ikm = ss, info = "citrate pq-inner v1" || lp(min id) || lp(max id) || lp(context) || dir)`,
  where `lp` is a u32 BE length prefix and the two peer ids are sorted
  (`LinkAuth::OuterChannel`, the v1 schedule unchanged).
- With `LinkAuth::PairingSecret(s)` (exactly 32 non-zero bytes):
  `k = HKDF-SHA-256(salt = T, ikm = ss || s, info = "citrate pq-inner v1" || " psk" || lp(min id) || lp(max id) || lp(context) || dir)`.
  A peer without `s`, or in the other mode, derives other keys and its first frame fails.
  Never a short code as `s`: a six-digit code falls to an offline search after one intercepted frame.
- Frame nonce `0x00000000 || counter (u64 BE)`, AAD `dir || epoch (u32 BE) || length header`.
- Every 2^20 frames per direction: `k' = HKDF-SHA-256(salt = "", ikm = k, info = "citrate pq-inner v1 rekey" || dir)`, epoch + 1, counter 0.
- Frames are strictly ordered; a dropped, replayed, reordered, reflected or
  changed frame fails and closes the receiving direction. A binding mismatch
  (other ids or context) gives different keys, so the first frame is the key
  confirmation. Plaintext per frame is at most 64 KiB.
