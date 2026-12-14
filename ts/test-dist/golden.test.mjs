// The BUILT package (dist/, what is published) against the Rust fixed vectors: the Rust golden
// objects (../golden/*.json, written once by tests/golden_gen.rs) open through dist/index.js, and
// the TS goldens Rust opens in tests/ts_interop.rs still open here. Run after `npm run build`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { envelope, sym, xwing, PqcError } from "../dist/index.js";

const h = (s) => Buffer.from(s, "hex");
const golden = (name) =>
  JSON.parse(readFileSync(new URL(`../../golden/${name}`, import.meta.url), "utf8"));

test("dist: the Rust CPE-1 golden opens, and a changed AAD is Authentication", () => {
  const g = golden("cpe1-v1.json");
  const d = { magic: h(g.magic), hkdfInfo: h(g.hkdf_info) };
  assert.ok(envelope.open(h(g.sk_seed), d, h(g.aad), h(g.blob)).equals(h(g.plaintext)));
  assert.throws(() => envelope.open(h(g.sk_seed), d, Buffer.from("other"), h(g.blob)), { kind: "Authentication" });
});

test("dist: the Rust CPS-1 golden opens", () => {
  const g = golden("cps1-v1.json");
  assert.ok(sym.openValue(h(g.key), h(g.aad), h(g.blob)).equals(h(g.plaintext)));
});

test("dist: the TS goldens (opened by Rust) open, and the public key derivation matches", () => {
  const e = golden("cpe1-ts-v1.json");
  assert.ok(
    envelope.open(h(e.sk_seed), { magic: h(e.magic), hkdfInfo: h(e.hkdf_info) }, h(e.aad), h(e.blob)).equals(h(e.plaintext)),
  );
  assert.equal(xwing.publicKeyFromSeed(h(e.sk_seed)).toString("hex"), e.pk);
  const s = golden("cps1-ts-v1.json");
  assert.ok(sym.openValue(h(s.key), h(s.aad), h(s.blob)).equals(h(s.plaintext)));
});

test("dist: round trip and the exported error type", () => {
  const { seed, publicKey: pk } = xwing.generate();
  const d = { magic: Buffer.from("TESTDIST"), hkdfInfo: Buffer.from("citrate-pqc/ts-dist-test") };
  const ct = envelope.seal(pk, d, Buffer.from("aad"), Buffer.from("hello"));
  assert.equal(envelope.open(seed, d, Buffer.from("aad"), ct).toString(), "hello");
  assert.throws(() => envelope.open(seed, d, Buffer.from("x"), ct), (e) => e instanceof PqcError);
});
