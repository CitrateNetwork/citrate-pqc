---
created: 2026-11-29T01:05:00Z
branch: feat/v60-l9-wp03-pqc-kem
author: Larry Klosowski (L9-WP03, with Claude Opus 5.5)
status: active
---

# Test vector sources

Every file under `vectors/` is a copy of, or a mechanical subset of, a public
test-vector file. The table records the upstream repository, the commit the copy
was taken from, the upstream path, and the SHA-256 of both the upstream file and
the vendored file. A vector file is never edited by hand. To refresh one, take the
new upstream file, regenerate any subset with the command below, and update this
table in the same commit.

| Vendored file | Upstream | Commit | Upstream path | Upstream SHA-256 | Vendored SHA-256 |
|---|---|---|---|---|---|
| `xwing/test-vectors.json` | https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem | `984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd` | `spec/test-vectors.json` | `409efe197550b22985b4a0419418a0c5f2c2b193426c55bd998399ec8d3e614d` | same (verbatim) |
| `acvp/keyGen-ML-KEM-768.json` | https://github.com/usnistgov/ACVP-Server | `975de31eb83d87039ec88934fdc47d8c312b892d` | `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json` | `d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b` | `499ab7dd2d7db96af7a8584d13714d983db3a1037a15542085442623f781ebd0` (subset) |
| `acvp/encapDecap-ML-KEM-768.json` | https://github.com/usnistgov/ACVP-Server | `975de31eb83d87039ec88934fdc47d8c312b892d` | `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json` | `a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f` | `507183d87e1fef5bb1694822b923c92eaffd4b18d98e9ecff65fd0c8ae174434` (subset) |
| `acvp/sigVer-ML-DSA-65.json` | https://github.com/usnistgov/ACVP-Server | `975de31eb83d87039ec88934fdc47d8c312b892d` | `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json` | `47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437` | `83b021e7f127236d6eacfd7e77f004d713366954cd10a67caf160c68f7a0c1b5` (subset) |
| `acvp/sigVer-SLH-DSA-SHA2-128s.json` | https://github.com/usnistgov/ACVP-Server | `975de31eb83d87039ec88934fdc47d8c312b892d` | `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json` | `a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792` | `c91107e562826149c0822b976c62093cef9966d5598387c5c40313a99c093031` (subset) |
| `acvp/keyGen-ML-DSA-65.json` | https://github.com/usnistgov/ACVP-Server | `975de31eb83d87039ec88934fdc47d8c312b892d` | `gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json` | `e67ee6540d40e11506c3c4e3b1f79fc1cefcd49820db99fc61f87cc8ba463baf` | `95519abb48cdf0635e733974bd3e45f534bafefb9ac3cdd27f06a6e8252423ed` (subset) |
| `acvp/keyGen-SLH-DSA-SHA2-128s.json` | https://github.com/usnistgov/ACVP-Server | `975de31eb83d87039ec88934fdc47d8c312b892d` | `gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json` | `d7c53a1b6450087047b57aae83a5a51a0ac89ecdb23ebe071e83fbb69ae9d920` | `c19077a7212ceeaf25fe2075b9cd0b3035e52448519f8379224bd31cef3ea98b` (subset) |
| `wycheproof/ed25519_test.json` | https://github.com/C2SP/wycheproof | `65ca494727a52944c204441c860b039e6786b99b` | `testvectors_v1/ed25519_test.json` | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` | same (verbatim) |
| `wycheproof/mldsa_65_verify_test.json` | https://github.com/C2SP/wycheproof | `65ca494727a52944c204441c860b039e6786b99b` | `testvectors_v1/mldsa_65_verify_test.json` | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` | same (verbatim) |
| `wycheproof/rsa_signature_3072_sha256_test.json` | https://github.com/C2SP/wycheproof | `65ca494727a52944c204441c860b039e6786b99b` | `testvectors_v1/rsa_signature_3072_sha256_test.json` | `0f5f18cabfaad3e2792e82f7e9882f8999049b456714de924b8a5e202f61ca43` | same (verbatim) |
| `wycheproof/x25519_test.json` | https://github.com/C2SP/wycheproof | `65ca494727a52944c204441c860b039e6786b99b` | `testvectors_v1/x25519_test.json` | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` | same (verbatim) |
| `wycheproof/aes_gcm_test.json` | https://github.com/C2SP/wycheproof | `65ca494727a52944c204441c860b039e6786b99b` | `testvectors_v1/aes_gcm_test.json` | `985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7` | same (verbatim) |
| `wycheproof/hkdf_sha256_test.json` | https://github.com/C2SP/wycheproof | `65ca494727a52944c204441c860b039e6786b99b` | `testvectors_v1/hkdf_sha256_test.json` | `bb2b462a38b251cb52a2aede706d6d4b62b26864f4e80c95497507ddb07c5f1e` | same (verbatim) |
| `cctv/strcmp-ML-KEM-768.txt` | https://github.com/C2SP/CCTV | `b88c4b206254ac543df240097e0f1fcc6a664821` | `ML-KEM/strcmp/ML-KEM-768.txt` | `2b09aa46d8b1c7b9a549a25f009cbd3937b98df177e868d3eb6395930079e4fa` | same (verbatim) |
| `cctv/modulus-ML-KEM-768.txt` | https://github.com/C2SP/CCTV | `b88c4b206254ac543df240097e0f1fcc6a664821` | `ML-KEM/modulus/ML-KEM-768.txt.gz` | `22308df988866e2731c9b79bfa0ce754ea962a77b198436d56bde6481a526af7` (gzip) | `1070efdae5c268a57935a33097316990831e7d4bb45d59abf0bfe4812535839a` (`gzip -dc`) |

The HKDF-SHA-256 file carries the three RFC 5869 SHA-256 test cases (tcId 1-3,
comment "RFC 5869"), so RFC 5869 is covered from the Wycheproof copy. Of the
AES-GCM file, only the groups CPE-1 and CPS-1 use (256-bit key, 96-bit nonce,
128-bit tag) are run; the file itself is verbatim.

The accumulated ML-KEM-768 check (10 000 cases) needs no file: inputs come from a
SHAKE-128 stream over the empty string, outputs are absorbed into a second
SHAKE-128, and the expected 32-byte output
`8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc` is the
`TestAccumulated` value in `src/crypto/mlkem/mlkem_test.go` of
https://github.com/golang/go at commit `3fabb12ed4319bf21867d5ad5ff0032b9f21c8b1`
(file SHA-256 `818bc011c3189462f5b8d2a611938b6ffecc265340248c1600ff178b23a116c8`).

Not vendored, on purpose: the C2SP/CCTV accumulated hashes and the CCTV
`unluckysample` vectors target FIPS 203 ipd, whose K-PKE.KeyGen computes G(d)
without the domain-separation byte that the final standard appends. Every
key-generation output differs, so those vectors cannot pass against a FIPS 203
final implementation (checked: both fail here while NIST ACVP passes). The CCTV
`strcmp` and `modulus` vectors do not depend on key generation and are vendored.

## Subset command (ACVP sigVer, L9-WP06)

The sigVer files carry every parameter set, interface and pre-hash mode (the
SLH-DSA file is 30 MB). The vendored files keep only the groups this crate
verifies, every field otherwise unchanged:

```python
import json
v = json.load(open(src))
v["testGroups"] = [g for g in v["testGroups"] if g["parameterSet"] == ps
                   and g.get("signatureInterface") == "external" and g.get("preHash") == "pure"]
json.dump(v, open(dst, "w"), indent=1); open(dst, "a").write("\n")
```

with `ps` = `ML-DSA-65` and `SLH-DSA-SHA2-128s`.

## Subset command (ACVP keyGen, L9-WP18 part 3a)

The ML-DSA and SLH-DSA keyGen files carry every parameter set. The vendored files
keep only the groups this crate signs with, every field otherwise unchanged:

```python
import json
v = json.load(open(src))
v["testGroups"] = [g for g in v["testGroups"] if g["parameterSet"] == ps]
json.dump(v, open(dst, "w"), indent=1); open(dst, "a").write("\n")
```

with `ps` = `ML-DSA-65` and `SLH-DSA-SHA2-128s`.

## Subset command (ACVP)

The ACVP files carry ML-KEM-512, -768 and -1024. The vendored files keep only the
ML-KEM-768 groups, every field otherwise unchanged:

```python
import json
v = json.load(open(src))
v["testGroups"] = [g for g in v["testGroups"] if g["parameterSet"] == "ML-KEM-768"]
json.dump(v, open(dst, "w"), indent=1); open(dst, "a").write("\n")
```

## Licenses

ACVP-Server is a NIST work (public domain in the US). Wycheproof is Apache-2.0.
C2SP/CCTV vectors are CC0-1.0. The X-Wing draft repository is under the IETF Trust
licence for code components in drafts (Simplified BSD).
