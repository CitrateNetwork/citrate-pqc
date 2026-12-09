// Writes golden/jws-dual-v1.json ONCE: a dual-signed identity token made exactly the way
// citrate-identity signs (oidc-provider RS256 compact token under RSA-3072, then
// pqCosignCompact: ML-DSA-65 pure, empty context, over `pqProtected.payload`), with node:crypto.
// The Rust crate (tests/jws_dual.rs) and the TS twin (test/jws.test.ts) both verify it.
// Never regenerate: run only when the file does not exist. `node ts/test/jws-golden-gen.ts`
// The private keys are generated here, used once and dropped; only public halves are written.
import { existsSync, writeFileSync } from "node:fs";
import { generateKeyPairSync, sign } from "node:crypto";

const out = new URL("../../golden/jws-dual-v1.json", import.meta.url);
if (existsSync(out)) throw new Error("jws-dual-v1.json exists; goldens are never regenerated");

const b64 = (b: Uint8Array | string) => Buffer.from(b).toString("base64url");
const rsa = generateKeyPairSync("rsa", { modulusLength: 3072, publicExponent: 0x10001 });
const pq = generateKeyPairSync("ml-dsa-65" as never) as unknown as ReturnType<typeof generateKeyPairSync>;
const rsaJwk = rsa.publicKey.export({ format: "jwk" }) as { n: string; e: string };
const pqJwk = pq.publicKey.export({ format: "jwk" }) as unknown as { kty: string; alg: string; pub: string };
if (pqJwk.kty !== "AKP" || pqJwk.alg !== "ML-DSA-65") throw new Error("unexpected ML-DSA JWK");

const rsaKid = "citrate-golden-rsa-v1";
const pqKid = "citrate-pq-golden-v1";
const claims = {
  iss: "https://auth.citrate.ai",
  sub: "golden-subject",
  aud: "citrate-core",
  iat: 1765238400,
  exp: 1765242000,
  nonce: "golden-nonce",
};
const prot = b64(JSON.stringify({ alg: "RS256", kid: rsaKid, typ: "JWT" }));
const payload = b64(JSON.stringify(claims));
const rsaSig = sign("RSA-SHA256", Buffer.from(`${prot}.${payload}`, "ascii"), rsa.privateKey);
const idToken = `${prot}.${payload}.${b64(rsaSig)}`;
const pqProt = b64(JSON.stringify({ alg: "ML-DSA-65", kid: pqKid, typ: "JWT" }));
const pqSig = sign(null, Buffer.from(`${pqProt}.${payload}`, "ascii"), pq.privateKey);

writeFileSync(
  out,
  JSON.stringify(
    {
      format: "citrate dual-signed identity token v1 (RS256 RSA-3072 + detached ML-DSA-65)",
      note: "format fixture written once by ts/test/jws-golden-gen.ts with node:crypto; never regenerate; public halves only",
      rsa_kid: rsaKid,
      pq_kid: pqKid,
      rsa_jwk: { kty: "RSA", alg: "RS256", use: "sig", kid: rsaKid, n: rsaJwk.n, e: rsaJwk.e },
      pq_jwk: { kty: "AKP", alg: "ML-DSA-65", use: "sig", kid: pqKid, pub: pqJwk.pub },
      pin: `${pqKid}:${pqJwk.pub}`,
      claims,
      id_token: idToken,
      citrate_pq_sig: `${pqProt}.${b64(pqSig)}`,
    },
    null,
    2,
  ) + "\n",
);
