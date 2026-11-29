---
created: 2026-11-29T00:55:00Z
branch: main
author: Larry Klosowski
status: active
visibility: PRIVATE (T1)
---

# citrate-pqc

The one shared post-quantum cryptography crate for the Citrate federation.
It implements the federation crypto profile (citrate-federation
`.agentile/adrs/ADR-2026-11-27-nist-crypto-profile.md`): X-Wing key establishment
(ML-KEM-768 + X25519), the CPE-1 recipient envelope and CPS-1 value format,
Ed25519 + ML-DSA-65 dual signatures, and read-only legacy readers.

This repository is private. Do not copy its contents, issues or review notes to a
public repository.

The crate lands one work package at a time (L9-WP03 onward, planset v060, lane L9).
