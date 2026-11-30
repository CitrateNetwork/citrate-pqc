// Cross-implementation: the Rust golden objects (golden/*.json, written once by
// tests/golden_gen.rs) open here, and objects sealed here open in Rust (golden/*-ts-v1.json,
// written once by test/golden-gen.ts and opened by tests/ts_interop.rs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { envelope, sym, xwing } from "../src/index.ts";

const h = (s: string) => Buffer.from(s, "hex");
const golden = (name: string) =>
  JSON.parse(readFileSync(new URL(`../../golden/${name}`, import.meta.url), "utf8")) as Record<string, string>;

test("ts_and_rust_cpe1_cross_open: the Rust CPE-1 golden opens", () => {
  const g = golden("cpe1-v1.json");
  const d = { magic: h(g.magic), hkdfInfo: h(g.hkdf_info) };
  assert.ok(envelope.open(h(g.sk_seed), d, h(g.aad), h(g.blob)).equals(h(g.plaintext)));
  assert.throws(() => envelope.open(h(g.sk_seed), d, Buffer.from("other"), h(g.blob)), { kind: "Authentication" });
});

test("the Rust CPS-1 golden opens", () => {
  const g = golden("cps1-v1.json");
  assert.ok(sym.openValue(h(g.key), h(g.aad), h(g.blob)).equals(h(g.plaintext)));
  assert.throws(() => sym.openValue(h(g.key), Buffer.from("other"), h(g.blob)), { kind: "Authentication" });
});

test("the TS goldens open here (Rust opens them in tests/ts_interop.rs)", () => {
  const e = golden("cpe1-ts-v1.json");
  assert.ok(
    envelope
      .open(h(e.sk_seed), { magic: h(e.magic), hkdfInfo: h(e.hkdf_info) }, h(e.aad), h(e.blob))
      .equals(h(e.plaintext)),
  );
  assert.equal(xwing.publicKeyFromSeed(h(e.sk_seed)).toString("hex"), e.pk);
  const s = golden("cps1-ts-v1.json");
  assert.ok(sym.openValue(h(s.key), h(s.aad), h(s.blob)).equals(h(s.plaintext)));
});

// Low-order and non-canonical X25519 points in ct_X (bytes 1104..1136 of the CPE-1 X-Wing
// ciphertext, offset 16 + 1088). The Rust crate computes ss_X with no contributory check (an
// all-zero ss_X for a low-order point), so the combiner and the DEK unwrap fail: Authentication.
// The twin must fail the same way, never with a raw OpenSSL error
// (tests/envelope_tests.rs::low_order_ct_x_is_authentication pins the Rust side).
export const LOW_ORDER_POINTS = [
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
  "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

test("a low-order X25519 point in ct_X opens as Authentication, as in Rust", () => {
  const g = golden("cpe1-v1.json");
  const d = { magic: h(g.magic), hkdfInfo: h(g.hkdf_info) };
  for (const p of LOW_ORDER_POINTS) {
    const b = h(g.blob);
    h(p).copy(b, 16 + 1088);
    assert.throws(() => envelope.open(h(g.sk_seed), d, h(g.aad), b), { kind: "Authentication" }, p);
    // decapsulate itself never throws on a modified ciphertext (implicit rejection)
    assert.equal(xwing.decapsulate(h(g.sk_seed), b.subarray(16, 16 + 1120)).length, 32, p);
  }
});

test("sealing to a public key whose X25519 half is low order does not throw", () => {
  // Parity with Rust: the X25519 shared secret is all zero, ML-KEM-768 still protects the
  // object, and the recipient's seed opens it.
  const { seed, publicKey } = xwing.generate();
  void seed;
  for (const p of LOW_ORDER_POINTS.slice(0, 4)) {
    const pk = Buffer.from(publicKey);
    h(p).copy(pk, 1184);
    const { ciphertext } = xwing.encapsulate(pk);
    assert.equal(ciphertext.length, xwing.CIPHERTEXT_LEN, p);
  }
});
