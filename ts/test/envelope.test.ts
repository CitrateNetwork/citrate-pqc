import { test } from "node:test";
import assert from "node:assert/strict";
import { envelope, sym, xwing } from "../src/index.ts";

const D = { magic: Buffer.from("CITRTST\0"), hkdfInfo: Buffer.from("citrate-pqc/ts-test.kek.v1") };
const D2 = { magic: Buffer.from("CITRTS2\0"), hkdfInfo: Buffer.from("citrate-pqc/ts-test2.kek.v1") };
const PT = Buffer.from("cpe-1 ts twin: never readable at rest");

test("seal_open_roundtrip, layout and lengths", () => {
  const { seed, publicKey } = xwing.generate();
  const ct = envelope.seal(publicKey, D, Buffer.from("row-1"), PT);
  assert.equal(ct.length, envelope.MIN_LEN + PT.length);
  assert.equal(ct.subarray(0, 8).toString("hex"), "4350453101010101");
  assert.ok(ct.subarray(8, 16).equals(D.magic));
  assert.ok(envelope.open(seed, D, Buffer.from("row-1"), ct).equals(PT));
  assert.equal(envelope.open(seed, D, Buffer.alloc(0), envelope.seal(publicKey, D, Buffer.alloc(0), Buffer.alloc(0))).length, 0);
});

test("bound to the key, the domain, the aad and every byte", () => {
  const { seed, publicKey } = xwing.generate();
  const ct = envelope.seal(publicKey, D, Buffer.from("row-1"), PT);
  assert.throws(() => envelope.open(xwing.generate().seed, D, Buffer.from("row-1"), ct), { kind: "Authentication" });
  assert.throws(() => envelope.open(seed, D2, Buffer.from("row-1"), ct), { kind: "Authentication" });
  assert.throws(() => envelope.open(seed, { magic: D.magic, hkdfInfo: D2.hkdfInfo }, Buffer.from("row-1"), ct), {
    kind: "Authentication",
  });
  assert.throws(() => envelope.open(seed, D, Buffer.from("row-2"), ct), { kind: "Authentication" });
  for (const at of [4, 5, 6, 7]) {
    const c = Buffer.from(ct);
    c[at] ^= 1;
    assert.throws(() => envelope.open(seed, D, Buffer.from("row-1"), c), { kind: "UnsupportedVersion" });
  }
  for (const at of [8, 16, 700, 1136, 1150, 1196, 1210, ct.length - 1]) {
    const c = Buffer.from(ct);
    c[at] ^= 1;
    assert.throws(() => envelope.open(seed, D, Buffer.from("row-1"), c), `byte ${at}`);
  }
  assert.throws(() => envelope.open(seed, D, Buffer.from("row-1"), ct.subarray(0, envelope.MIN_LEN - 1)), {
    kind: "InvalidLength",
  });
});

test("rewrap_keeps_payload", () => {
  const a = xwing.generate();
  const b = xwing.generate();
  const ct = envelope.seal(a.publicKey, D, Buffer.from("r"), PT);
  const moved = envelope.rewrap(a.seed, b.publicKey, D, Buffer.from("r"), ct);
  assert.ok(moved.subarray(0, 16).equals(ct.subarray(0, 16)));
  assert.ok(moved.subarray(envelope.PAYLOAD_NONCE_OFFSET).equals(ct.subarray(envelope.PAYLOAD_NONCE_OFFSET)));
  assert.ok(envelope.open(b.seed, D, Buffer.from("r"), moved).equals(PT));
  assert.throws(() => envelope.open(a.seed, D, Buffer.from("r"), moved), { kind: "Authentication" });
  const damaged = Buffer.from(ct);
  damaged[damaged.length - 1] ^= 1;
  assert.throws(() => envelope.rewrap(a.seed, b.publicKey, D, Buffer.from("r"), damaged), { kind: "Authentication" });
});

test("domain policy: 8-byte magic, non-empty label", () => {
  const { publicKey } = xwing.generate();
  assert.throws(() => envelope.seal(publicKey, { magic: Buffer.alloc(7), hkdfInfo: D.hkdfInfo }, Buffer.alloc(0), PT), {
    kind: "Policy",
  });
  assert.throws(() => envelope.seal(publicKey, { magic: D.magic, hkdfInfo: Buffer.alloc(0) }, Buffer.alloc(0), PT), {
    kind: "Policy",
  });
});

test("CPS-1 round trip, binding and a fresh salt per value", () => {
  const k = Buffer.alloc(32, 7);
  const a = sym.sealValue(k, Buffer.from("cf|key"), PT);
  const b = sym.sealValue(k, Buffer.from("cf|key"), PT);
  assert.ok(!a.subarray(5, 37).equals(b.subarray(5, 37)));
  assert.equal(a.length, sym.MIN_LEN + PT.length);
  assert.ok(sym.openValue(k, Buffer.from("cf|key"), a).equals(PT));
  assert.throws(() => sym.openValue(Buffer.alloc(32, 8), Buffer.from("cf|key"), a), { kind: "Authentication" });
  assert.throws(() => sym.openValue(k, Buffer.from("cf|kez"), a), { kind: "Authentication" });
  const c = Buffer.from(a);
  c[40] ^= 1;
  assert.throws(() => sym.openValue(k, Buffer.from("cf|key"), c), { kind: "Authentication" });
  assert.throws(() => sym.openValue(k, Buffer.alloc(0), a.subarray(0, 64)), { kind: "InvalidLength" });
  assert.throws(() => sym.sealValue(Buffer.alloc(31), Buffer.alloc(0), PT), { kind: "InvalidLength" });
});
