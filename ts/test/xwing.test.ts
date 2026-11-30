// X-Wing against the upstream draft vectors (vectors/xwing/test-vectors.json, vendored verbatim;
// provenance in vectors/SOURCES.md): the public key from the seed and the decapsulated shared
// secret match byte for byte. Encapsulation in node:crypto is randomized only, so the encaps
// direction is covered by round trips here and by the Rust crate's derandomized KATs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as xwing from "../src/xwing.ts";

const h = (s: string) => Buffer.from(s, "hex");
const vectors = JSON.parse(readFileSync(new URL("../../vectors/xwing/test-vectors.json", import.meta.url), "utf8")) as {
  sk: string;
  pk: string;
  ct: string;
  ss: string;
}[];

test("upstream vectors: public key and decapsulation", () => {
  assert.equal(vectors.length, 3);
  for (const v of vectors) {
    assert.equal(xwing.publicKeyFromSeed(h(v.sk)).toString("hex"), v.pk);
    assert.equal(xwing.decapsulate(h(v.sk), h(v.ct)).toString("hex"), v.ss);
  }
});

test("round trip, and fresh randomness per encapsulation", () => {
  const { seed, publicKey } = xwing.generate();
  assert.equal(seed.length, xwing.SECRET_KEY_LEN);
  assert.equal(publicKey.length, xwing.PUBLIC_KEY_LEN);
  const a = xwing.encapsulate(publicKey);
  const b = xwing.encapsulate(publicKey);
  assert.equal(a.ciphertext.length, xwing.CIPHERTEXT_LEN);
  assert.ok(!a.ciphertext.equals(b.ciphertext));
  assert.ok(xwing.decapsulate(seed, a.ciphertext).equals(a.sharedSecret));
  assert.ok(xwing.decapsulate(seed, b.ciphertext).equals(b.sharedSecret));
});

test("a changed ciphertext gives an unrelated secret (implicit rejection)", () => {
  const { seed, publicKey } = xwing.generate();
  const { ciphertext, sharedSecret } = xwing.encapsulate(publicKey);
  for (const at of [0, 500, 1087, 1100]) {
    const c = Buffer.from(ciphertext);
    c[at] ^= 1;
    let ss: Buffer | null = null;
    try {
      ss = xwing.decapsulate(seed, c);
    } catch {
      // the X25519 half may refuse a point that no longer parses; either way no shared secret
    }
    assert.ok(ss === null || !ss.equals(sharedSecret), `byte ${at}`);
  }
});

test("wrong lengths are refused", () => {
  assert.throws(() => xwing.publicKeyFromSeed(Buffer.alloc(31)), { kind: "InvalidLength" });
  assert.throws(() => xwing.encapsulate(Buffer.alloc(1215)), { kind: "InvalidLength" });
  assert.throws(() => xwing.decapsulate(Buffer.alloc(32), Buffer.alloc(1119)), { kind: "InvalidLength" });
});

test("an ML-KEM public key that fails the FIPS 203 modulus check is refused", () => {
  const { publicKey } = xwing.generate();
  const bad = Buffer.from(publicKey);
  bad[0] = 0xff;
  bad[1] = 0x0f; // first 12-bit coefficient = 0xfff >= q
  assert.throws(() => xwing.encapsulate(bad), { kind: "InvalidLength" });
});
