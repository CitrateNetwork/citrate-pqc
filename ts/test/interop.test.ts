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
