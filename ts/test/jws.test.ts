// jws (CONSUMER-VERIFIERS): the TS twin of citrate_pqc::jws. Golden cross-check with Rust,
// Wycheproof ML-DSA-65 verify vectors through the same node:crypto primitive the verifier uses,
// and every refusal the API promises (missing pin, missing or failing ML-DSA half, RSA < 3072,
// header rules, strict encoding). Node 24.7+.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import * as jws from "../src/jws.ts";

const root = (p: string) => new URL(`../../${p}`, import.meta.url);
const golden = JSON.parse(readFileSync(root("golden/jws-dual-v1.json"), "utf8"));
const b64 = (b: Uint8Array | string) => Buffer.from(b).toString("base64url");
const kind = (k: jws.JwsErrorKind) => (e: unknown) => e instanceof jws.JwsError && e.kind === k;

function rsaKeys(bits: number, kid: string) {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: bits });
  const j = publicKey.export({ format: "jwk" }) as { n: string; e: string };
  return { kid, privateKey, jwk: { kty: "RSA", alg: "RS256", use: "sig", kid, n: j.n, e: j.e } };
}
function pqKeys(kid: string) {
  const { publicKey, privateKey } = generateKeyPairSync("ml-dsa-65" as never) as unknown as {
    publicKey: KeyObject;
    privateKey: KeyObject;
  };
  const pub = (publicKey.export({ format: "jwk" }) as unknown as { pub: string }).pub;
  return { kid, privateKey, pub, pin: `${kid}:${pub}` };
}
const RSA = rsaKeys(3072, "rsa-1");
const PQ = pqKeys("citrate-pq-a");

function token(
  o: {
    rsa?: ReturnType<typeof rsaKeys>;
    pq?: ReturnType<typeof pqKeys>;
    hdr?: Record<string, unknown>;
    pqHdr?: Record<string, unknown>;
    claims?: Record<string, unknown>;
  } = {},
) {
  const rsa = o.rsa ?? RSA;
  const pq = o.pq ?? PQ;
  const prot = b64(JSON.stringify(o.hdr ?? { alg: "RS256", kid: rsa.kid, typ: "JWT" }));
  const payload = b64(JSON.stringify(o.claims ?? { iss: "https://auth.citrate.ai", sub: "u1" }));
  const compact = `${prot}.${payload}.${b64(sign("RSA-SHA256", Buffer.from(`${prot}.${payload}`), rsa.privateKey))}`;
  const pProt = b64(JSON.stringify(o.pqHdr ?? { alg: "ML-DSA-65", kid: pq.kid, typ: "JWT" }));
  const detached = `${pProt}.${b64(sign(null, Buffer.from(`${pProt}.${payload}`), pq.privateKey))}`;
  return { compact, detached };
}
const opts = (pins = jws.parsePins(PQ.pin), keys: unknown[] = [RSA.jwk]) => ({ pins, rsaJwks: { keys } as never });

test("constants are frozen across Rust and TS", () => {
  assert.equal(jws.PIN_ENV, "CITRATE_IDENTITY_PQ_PIN");
  assert.equal(jws.MAX_PINS, 2);
  assert.equal(jws.RSA_MIN_BITS, 3072);
});

test("the golden token (node:crypto, read by Rust too) verifies under its pin and JWKS", () => {
  const out = jws.verifyDualCompact(golden.id_token, golden.citrate_pq_sig, {
    pins: jws.parsePins(golden.pin),
    rsaJwks: { keys: [golden.rsa_jwk, golden.pq_jwk] },
    typ: "JWT",
  });
  assert.deepEqual(out.claims, golden.claims);
  assert.equal(out.pqKid, golden.pq_kid);
  assert.equal(out.rsaKid, golden.rsa_kid);
});

test("Wycheproof ML-DSA-65 verify vectors through the verifier's primitive", () => {
  const f = JSON.parse(readFileSync(root("vectors/wycheproof/mldsa_65_verify_test.json"), "utf8"));
  assert.equal(f.algorithm, "ML-DSA-65");
  let [valid, invalid, ctxSkipped] = [0, 0, 0];
  for (const g of f.testGroups) {
    const pk = Buffer.from(g.publicKey, "hex");
    for (const t of g.tests) {
      // JWS uses the empty context only; cases with a context are covered in Rust (sig_kat.rs).
      if (t.ctx !== undefined && t.ctx !== "") {
        ctxSkipped++;
        continue;
      }
      const ok = jws.mldsa65Verify(pk, Buffer.from(t.msg, "hex"), Buffer.from(t.sig, "hex"));
      if (t.result === "valid") {
        assert.ok(ok, `tc ${t.tcId} must verify`);
        valid++;
      } else {
        assert.equal(t.result, "invalid", `tc ${t.tcId}`);
        assert.ok(!ok, `tc ${t.tcId} must not verify`);
        invalid++;
      }
    }
  }
  assert.ok(valid > 0 && invalid > 0, `ran ${valid} valid, ${invalid} invalid, ${ctxSkipped} ctx`);
  assert.equal(valid + invalid + ctxSkipped, 210, "every case was seen");
});

test("Wycheproof RSA-3072 SHA-256 PKCS#1 v1.5 vectors through the verifier's RS256 primitive", () => {
  const f = JSON.parse(readFileSync(root("vectors/wycheproof/rsa_signature_3072_sha256_test.json"), "utf8"));
  assert.equal(f.algorithm, "RSASSA-PKCS1-v1_5");
  const counts = { valid: 0, invalid: 0, acceptable: 0 };
  for (const g of f.testGroups) {
    assert.equal(g.sha, "SHA-256");
    for (const t of g.tests) {
      const ok = jws.rs256Verify(g.keyJwk.n, g.keyJwk.e, Buffer.from(t.msg, "hex"), Buffer.from(t.sig, "hex"));
      if (t.result === "valid") assert.ok(ok, `tc ${t.tcId} must verify`);
      else if (t.result === "invalid") assert.ok(!ok, `tc ${t.tcId} must not verify`);
      counts[t.result as keyof typeof counts]++;
    }
  }
  assert.equal(counts.valid + counts.invalid + counts.acceptable, f.numberOfTests, "every case ran");
  assert.ok(counts.valid > 0 && counts.invalid > 0);
});

test("rs256Verify refuses a key under 3072 bits", () => {
  const small = rsaKeys(2048, "s");
  assert.throws(() => jws.rs256Verify(small.jwk.n, small.jwk.e, Buffer.from("m"), Buffer.alloc(256)), kind("Malformed"));
});

test("an empty pin refuses everything (NotPinned), with a clear message", () => {
  for (const v of [undefined, null, "", "  "]) assert.throws(() => jws.parsePins(v), kind("NotPinned"));
  const { compact, detached } = token();
  assert.throws(() => jws.verifyDualCompact(compact, detached, opts([] as never)), (e: unknown) => {
    return e instanceof jws.JwsError && e.kind === "NotPinned" && e.message.includes("CITRATE_IDENTITY_PQ_PIN");
  });
});

test("malformed pins are refused", () => {
  const k = PQ.pub;
  for (const bad of [
    "k1",
    `:${k}`,
    `k1:${k.slice(0, -4)}`,
    `k1:${k}=`,
    `k1:${k},k1:${k}`,
    `a:${k},b:${k},c:${k}`,
    `k 1:${k}`,
    `${"k".repeat(129)}:${k}`,
  ]) {
    assert.throws(() => jws.parsePins(bad), kind("BadPin"), bad.slice(0, 30));
  }
  assert.equal(jws.parsePins(`${PQ.pin},${pqKeys("b").pin}`).length, 2);
});

test("a fresh token verifies; a missing or failing ML-DSA half is refused (no RSA-only path)", () => {
  const { compact, detached } = token();
  assert.equal(jws.verifyDualCompact(compact, detached, opts()).pqKid, "citrate-pq-a");
  for (const d of [undefined, "", ".", "abc", "a.b.c"]) {
    assert.throws(() => jws.verifyDualCompact(compact, d, opts()), kind("Malformed"), String(d));
  }
  const other = token({ claims: { sub: "attacker" } });
  assert.throws(() => jws.verifyDualCompact(other.compact, detached, opts()), kind("Signature"));
  const forged = token({ pq: { ...pqKeys("citrate-pq-a") } });
  assert.throws(() => jws.verifyDualCompact(forged.compact, forged.detached, opts()), kind("Signature"));
});

test("the ML-DSA key comes only from the pin, never from the JWKS", () => {
  const rogue = pqKeys("citrate-pq-rogue");
  const { compact, detached } = token({ pq: rogue });
  const jwksWithRogue = [RSA.jwk, { kty: "AKP", alg: "ML-DSA-65", kid: rogue.kid, pub: rogue.pub }];
  assert.throws(() => jws.verifyDualCompact(compact, detached, opts(undefined, jwksWithRogue)), kind("UnpinnedKey"));
});

test("a failing RSA half is refused even when ML-DSA verifies", () => {
  const { compact, detached } = token();
  const parts = compact.split(".");
  const sig = Buffer.from(parts[2]!, "base64url");
  sig[0] ^= 1;
  assert.throws(
    () => jws.verifyDualCompact(`${parts[0]}.${parts[1]}.${b64(sig)}`, detached, opts()),
    kind("Signature"),
  );
});

test("RSA keys under 3072 bits are refused", () => {
  const small = rsaKeys(2048, "rsa-small");
  const { compact, detached } = token({ rsa: small });
  assert.throws(() => jws.verifyDualCompact(compact, detached, opts(undefined, [small.jwk])), kind("Malformed"));
});

test("header rules", () => {
  for (const pqHdr of [
    { alg: "ML-DSA-65", kid: PQ.kid, typ: "JWT", jwk: {} },
    { alg: "ML-DSA-44", kid: PQ.kid, typ: "JWT" },
    { alg: "ML-DSA-65", kid: PQ.kid, typ: "at+jwt" },
    { alg: "ML-DSA-65", typ: "JWT" },
  ]) {
    const t = token({ pqHdr });
    assert.throws(() => jws.verifyDualCompact(t.compact, t.detached, opts()), kind("Malformed"), JSON.stringify(pqHdr));
  }
  for (const hdr of [
    { alg: "none", kid: RSA.kid, typ: "JWT" },
    { alg: "RS256", kid: RSA.kid, typ: "JWT", jku: "https://x" },
    { alg: "RS256", kid: RSA.kid, typ: "JWT", crit: ["b64"] },
  ]) {
    const t = token({ hdr });
    assert.throws(() => jws.verifyDualCompact(t.compact, t.detached, opts()), kind("Malformed"), JSON.stringify(hdr));
  }
  const t = token();
  assert.throws(() => jws.verifyDualCompact(t.compact, t.detached, { ...opts(), typ: "logout+jwt" }), kind("Malformed"));
});

test("strict compact shape and canonical base64url", () => {
  const { compact, detached } = token();
  const [a, b, c] = compact.split(".");
  for (const bad of [`${a}.${b}`, `${compact}.x`, `${a}.${b}.`, `${a}=.${b}.${c}`, `${a}.${b}+.${c}`]) {
    assert.throws(() => jws.verifyDualCompact(bad, detached, opts()), kind("Malformed"), bad.slice(0, 40));
  }
});
