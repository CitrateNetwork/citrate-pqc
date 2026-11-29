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
| `wycheproof/x25519_test.json` | https://github.com/C2SP/wycheproof | `65ca494727a52944c204441c860b039e6786b99b` | `testvectors_v1/x25519_test.json` | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` | same (verbatim) |
| `cctv/strcmp-ML-KEM-768.txt` | https://github.com/C2SP/CCTV | `b88c4b206254ac543df240097e0f1fcc6a664821` | `ML-KEM/strcmp/ML-KEM-768.txt` | `2b09aa46d8b1c7b9a549a25f009cbd3937b98df177e868d3eb6395930079e4fa` | same (verbatim) |
| `cctv/unluckysample-ML-KEM-768.txt` | https://github.com/C2SP/CCTV | `b88c4b206254ac543df240097e0f1fcc6a664821` | `ML-KEM/unluckysample/ML-KEM-768.txt` | `fede6f787581dc708e5c3337d7e49de33333d23023470668cd0588b65ad0ba90` | same (verbatim) |
| `cctv/modulus-ML-KEM-768.txt` | https://github.com/C2SP/CCTV | `b88c4b206254ac543df240097e0f1fcc6a664821` | `ML-KEM/modulus/ML-KEM-768.txt.gz` | `22308df988866e2731c9b79bfa0ce754ea962a77b198436d56bde6481a526af7` (gzip) | `1070efdae5c268a57935a33097316990831e7d4bb45d59abf0bfe4812535839a` (`gzip -dc`) |

The CCTV accumulated ML-KEM-768 check (10 000 cases) needs no file: the inputs come
from a SHAKE-128 stream over the empty string and the expected output hash
`f7db260e1137a742e05fe0db9525012812b004d29040a5b606aad3d134b548d3` is published in
`ML-KEM/README.md` of C2SP/CCTV at the commit above.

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
