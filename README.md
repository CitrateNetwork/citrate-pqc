---
created: 2026-11-29T00:55:00Z
branch: main
author: Larry Klosowski
status: active
visibility: PUBLIC (T1, owner sign-off 2026-11-29, Rule 13)
---

# citrate-pqc

The one shared post-quantum cryptography crate for the Citrate federation.
It implements the federation crypto profile (citrate-federation
`.agentile/adrs/ADR-2026-11-27-nist-crypto-profile.md`): X-Wing key establishment
(ML-KEM-768 + X25519), the CPE-1 recipient envelope and CPS-1 value format,
Ed25519 + ML-DSA-65 dual signatures, and read-only legacy readers.

Report suspected vulnerabilities privately through a GitHub security advisory
on this repository, not in a public issue or pull request.

The crate lands one work package at a time (L9-WP03 onward, planset v060, lane L9).

## TypeScript twin (`ts/`)

`@citrate/pqc-envelope` implements X-Wing, CPE-1 and CPS-1 for the federation's Node services
with `node:crypto` only (Node 24.7 or later, for ML-KEM; no npm dependencies). It is the same wire
format: `ts/test/` checks it against the upstream X-Wing vectors and the Rust goldens in
`golden/`, and `tests/ts_interop.rs` opens objects the twin sealed (`golden/*-ts-v1.json`). Run
`cd ts && npm test`. Services vendor `ts/src/` (L9-WP17).
