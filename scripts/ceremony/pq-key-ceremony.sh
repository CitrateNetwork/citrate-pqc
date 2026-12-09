#!/usr/bin/env bash
# The 0.6.0 post-quantum key ceremony (owner decision 2026-12-07: 0.6.0 enforces Ed25519 +
# ML-DSA-65 on release, catalog and capsule artifacts). OWNER ONLY, on an OFFLINE machine.
#
# Mints, in one sitting, every seed 0.6.0 needs, and writes ONE public file to carry back online:
#   updater   Ed25519 + ML-DSA-65  (signs feed entries: release-sign update)
#   catalog   Ed25519 + ML-DSA-65  (signs the Store and Component catalogs: release-sign catalog)
#   capsule   ML-DSA-65            (signs the capsule fleet: cit-capsule-sign pack)
#   kyc       X-Wing recovery key  (citrate-identity KYC DEK escrow; services hold the public key)
#
# Usage:  pq-key-ceremony.sh <release-sign binary> <new output dir>
#   Build release-sign BEFORE going offline, at the citrate-pqc rev Core pins, and record its
#   sha256 in the ceremony log:
#     cargo build --release --locked --example release-sign --features sign
#     sha256sum target/release/examples/release-sign
#
# Nothing here reads the network; the script refuses to run with a default route (online).
# Seeds are written owner-only (0600) in a 0700 directory, never overwritten, never printed.
set -euo pipefail

RS="${1:?usage: pq-key-ceremony.sh <release-sign binary> <new output dir>}"
OUT="${2:?usage: pq-key-ceremony.sh <release-sign binary> <new output dir>}"

offline() {
  if command -v ip >/dev/null 2>&1; then ! ip route show default 2>/dev/null | grep -q .;
  else ! route -n get default >/dev/null 2>&1; fi
}
if [ "${CEREMONY_ALLOW_ONLINE:-0}" != "1" ] && ! offline; then
  echo "refusing: this machine has a default route (it is online). Disconnect, then run again." >&2
  exit 1
fi
[ -x "$RS" ] || { echo "not an executable: $RS" >&2; exit 1; }
[ ! -e "$OUT" ] || { echo "refusing: $OUT exists (a ceremony never reuses a directory)" >&2; exit 1; }
umask 077
mkdir -m 700 "$OUT"
mkdir -m 700 "$OUT/seeds"

echo "release-sign sha256: $(shasum -a 256 "$RS" 2>/dev/null || sha256sum "$RS")" | tee "$OUT/ceremony.log"
date -u +"started %Y-%m-%dT%H:%M:%SZ" | tee -a "$OUT/ceremony.log"

gen() { # <alg> <name>  -> prints the hex public key
  local line
  line="$("$RS" keygen --alg "$1" "$OUT/seeds/$2.seed" | grep '^PUBKEY=')"
  echo "${line#PUBKEY=}"
}

UPD_ED=$(gen ed25519   updater-ed25519)
UPD_PQ=$(gen ml-dsa-65 updater-ml-dsa-65)
CAT_ED=$(gen ed25519   catalog-ed25519)
CAT_PQ=$(gen ml-dsa-65 catalog-ml-dsa-65)
CAP_PQ=$(gen ml-dsa-65 capsule-ml-dsa-65)
KYC_LINE="$("$RS" keygen --alg x-wing "$OUT/seeds/kyc-recovery-x-wing.seed" | grep '^PUBKEY_B64=')"
KYC_B64="${KYC_LINE#PUBKEY_B64=}"

# Re-derive every public key from its seed and compare (catches a short write or a mix-up).
check() { # <alg> <name> <expected hex>
  local got
  got="$("$RS" pubkey --alg "$1" "$OUT/seeds/$2.seed" | grep '^PUBKEY=')"
  [ "${got#PUBKEY=}" = "$3" ] || { echo "MISMATCH re-deriving $2" >&2; exit 1; }
}
check ed25519   updater-ed25519   "$UPD_ED"
check ml-dsa-65 updater-ml-dsa-65 "$UPD_PQ"
check ed25519   catalog-ed25519   "$CAT_ED"
check ml-dsa-65 catalog-ml-dsa-65 "$CAT_PQ"
check ml-dsa-65 capsule-ml-dsa-65 "$CAP_PQ"
[ "$UPD_ED" != "$CAT_ED" ] && [ "$UPD_PQ" != "$CAT_PQ" ] || { echo "updater and catalog keys collide" >&2; exit 1; }

# The ONE file that goes back online: public halves only.
cat > "$OUT/public.json" <<JSON
{
  "core_pq_release_keys": {
    "format": "citrate-core pq release keys v1",
    "note": "Public halves only, pinned after the owner's PQ key ceremony (SIGNING_AND_REROLL_RUNBOOK_0.6.0 section 7). Empty until then. Lower-case hex: ed25519 32 bytes, ml_dsa_65 1952 bytes. scripts/ci/pq-release-keys.mjs refuses a signed release of 0.6.0+ while any is empty.",
    "updater": { "ed25519": "$UPD_ED", "ml_dsa_65": "$UPD_PQ" },
    "catalog": { "ed25519": "$CAT_ED", "ml_dsa_65": "$CAT_PQ" }
  },
  "agent_runtime_capsule_ml_dsa_65": "$CAP_PQ",
  "identity_kyc_pq_recovery_pubkey_b64": "$KYC_B64"
}
JSON
chmod 644 "$OUT/public.json"
( cd "$OUT/seeds" && (shasum -a 256 *.seed 2>/dev/null || sha256sum *.seed) ) > "$OUT/seeds.sha256"
date -u +"finished %Y-%m-%dT%H:%M:%SZ" | tee -a "$OUT/ceremony.log"
echo "public.json sha256: $(shasum -a 256 "$OUT/public.json" 2>/dev/null || sha256sum "$OUT/public.json")" | tee -a "$OUT/ceremony.log"
cat <<MSG

Done. Next (owner):
  1. Copy $OUT/seeds/ to TWO offline media (encrypted), verify each with seeds.sha256, then
     securely delete $OUT/seeds from this machine if it is not the signing machine.
  2. Carry ONLY $OUT/public.json (and ceremony.log) back online.
  3. Pin the public halves (SIGNING_AND_REROLL_RUNBOOK_0.6.0 section 7, "Pinning").
MSG
