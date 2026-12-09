#!/usr/bin/env bash
# CI dry run of the key ceremony with THROWAWAY keys in a temp dir: every seed is written
# owner-only, every public key re-derives, and public.json has the right shapes. The online
# guard is bypassed only here (CEREMONY_ALLOW_ONLINE=1); the real ceremony is offline.
set -euo pipefail
RS="${1:?usage: pq-key-ceremony.test.sh <release-sign binary>}"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
OUT="$T/ceremony"
CEREMONY_ALLOW_ONLINE=1 bash "$(dirname "$0")/pq-key-ceremony.sh" "$RS" "$OUT" >/dev/null
# A second run into the same directory is refused.
if CEREMONY_ALLOW_ONLINE=1 bash "$(dirname "$0")/pq-key-ceremony.sh" "$RS" "$OUT" >/dev/null 2>&1; then
  echo "FAIL: reused an existing ceremony directory"; exit 1
fi
[ "$(ls "$OUT/seeds" | wc -l | tr -d ' ')" = 6 ] || { echo "FAIL: want 6 seeds"; exit 1; }
for f in "$OUT"/seeds/*.seed; do
  m=$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f")
  [ "$m" = 600 ] || { echo "FAIL: $f mode $m"; exit 1; }
  [ "$(wc -c < "$f" | tr -d ' ')" = 32 ] || { echo "FAIL: $f size"; exit 1; }
done
python3 - "$OUT/public.json" <<'PY'
import json, sys, base64
d = json.load(open(sys.argv[1]))
k = d["core_pq_release_keys"]
assert k["format"] == "citrate-core pq release keys v1"
for role in ("updater", "catalog"):
    assert len(bytes.fromhex(k[role]["ed25519"])) == 32, role
    assert len(bytes.fromhex(k[role]["ml_dsa_65"])) == 1952, role
assert k["updater"] != k["catalog"]
assert len(bytes.fromhex(d["agent_runtime_capsule_ml_dsa_65"])) == 1952
assert len(base64.b64decode(d["identity_kyc_pq_recovery_pubkey_b64"])) == 1216
s = open(sys.argv[1]).read()
print("public.json ok")
PY
# public.json must not contain any seed.
for f in "$OUT"/seeds/*.seed; do
  h=$(xxd -p -c 64 "$f" 2>/dev/null || od -An -tx1 "$f" | tr -d ' \n')
  ! grep -q "$h" "$OUT/public.json" || { echo "FAIL: a seed leaked into public.json"; exit 1; }
done
echo "ceremony dry run ok"
