// Writes golden/cpe1-ts-v1.json and golden/cps1-ts-v1.json ONCE (format fixtures sealed by the TS
// twin, opened by the Rust crate in tests/ts_interop.rs). Never regenerate: run only when the
// files do not exist. `node ts/test/golden-gen.ts`
import { existsSync, writeFileSync } from "node:fs";
import { envelope, sym, xwing } from "../src/index.ts";

const out = (name: string) => new URL(`../../golden/${name}`, import.meta.url);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
for (const n of ["cpe1-ts-v1.json", "cps1-ts-v1.json"]) {
  if (existsSync(out(n))) throw new Error(`${n} exists; goldens are never regenerated`);
}
const pt = Buffer.from("CPE-1 v1 golden plaintext from the TypeScript twin (L9-WP17)");
const { seed, publicKey } = xwing.generate();
const magic = Buffer.from("CITRTSG\0");
const info = Buffer.from("citrate-pqc.golden.ts.cpe1.kek.v1");
const aad = Buffer.from("golden/ts/cpe1/aad");
const blob = envelope.seal(publicKey, { magic, hkdfInfo: info }, aad, pt);
writeFileSync(
  out("cpe1-ts-v1.json"),
  JSON.stringify(
    {
      format: "CPE-1 v1",
      note: "format fixture written once by ts/test/golden-gen.ts; never regenerate",
      sk_seed: hex(seed),
      pk: hex(publicKey),
      magic: hex(magic),
      hkdf_info: hex(info),
      aad: hex(aad),
      plaintext: hex(pt),
      blob: hex(blob),
    },
    null,
    2,
  ) + "\n",
);
const key = xwing.generate().seed; // 32 random bytes
const sAad = Buffer.from("golden/ts/cps1/aad");
const sPt = Buffer.from("CPS-1 v1 golden plaintext from the TypeScript twin (L9-WP17)");
writeFileSync(
  out("cps1-ts-v1.json"),
  JSON.stringify(
    {
      format: "CPS-1 v1",
      note: "format fixture written once by ts/test/golden-gen.ts; never regenerate",
      key: hex(key),
      aad: hex(sAad),
      plaintext: hex(sPt),
      blob: hex(sym.sealValue(key, sAad, sPt)),
    },
    null,
    2,
  ) + "\n",
);
