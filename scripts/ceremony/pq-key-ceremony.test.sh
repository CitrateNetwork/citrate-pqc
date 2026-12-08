#!/usr/bin/env bash
# CI dry run of the key ceremony with THROWAWAY keys in a temp dir: every seed is written
# owner-only, every public key re-derives, the two media copies verify, and public.json has the
# right shapes and no secret. The online guard is bypassed only here (CEREMONY_ALLOW_ONLINE=1),
# and so is the separate-device check (one CI disk; CEREMONY_ALLOW_SAME_DEVICE=1); the real
# ceremony is offline on two media.
set -euo pipefail
RS="${1:?usage: pq-key-ceremony.test.sh <release-sign binary>}"
CER="$(dirname "$0")/pq-key-ceremony.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
OUT="$T/ceremony"
printf '# throwaway labels (no real genesis book)\ntest-treasury\ntest-reserve\n' > "$T/accounts"
printf 'producer-a.example\nbootnode-b.example\n' > "$T/producers"
mkdir "$T/media-a" "$T/media-b"
run() { CEREMONY_ALLOW_ONLINE=1 CEREMONY_ALLOW_SAME_DEVICE=1 bash "$CER" "$RS" "$@"; }
fails() { if run "$@" >/dev/null 2>&1; then echo "FAIL: accepted: $*"; exit 1; fi; }

# K3 address derivation known answer: secp256k1 scalar 1 -> 0x7e5f4552091a69125d5dfcb7b8c2659029395bdf.
printf '\x00%.0s' $(seq 1 31) > "$T/one.seed"; printf '\x01' >> "$T/one.seed"; chmod 600 "$T/one.seed"
"$RS" pubkey --alg secp256k1 "$T/one.seed" | grep -qx 'ADDRESS=0x7e5f4552091a69125d5dfcb7b8c2659029395bdf' \
  || { echo "FAIL: secp256k1 address known answer"; exit 1; }

# Online refusal (fail closed), Linux probes stubbed: each condition alone refuses; clean passes.
if [ "$(uname -s)" = Linux ]; then
  STUB="$T/stub"; mkdir "$STUB"
  stub() { # <v4 route> <v6 route> <link lines> <resolves 0|1> <ip exit>
    printf '#!/bin/sh\ncase "$1 $2" in\n "-4 route") printf "%%s" "%s";;\n "-6 route") printf "%%s" "%s";;\n "-o link") printf "%%b" "%s";;\nesac\nexit %s\n' "$1" "$2" "$3" "$5" > "$STUB/ip"
    printf '#!/bin/sh\nexit %s\n' "$([ "$4" = 1 ] && echo 0 || echo 2)" > "$STUB/getent"
    chmod +x "$STUB/ip" "$STUB/getent"
  }
  LO='1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n2: eth0: <BROADCAST,MULTICAST> mtu 1500 state DOWN'
  guard() { # exit 0 when the guard refuses (online), 1 when it lets the run proceed
    mkdir -p "$T/g"; rm -rf "$T/g/out" "$T/g/a" "$T/g/b"; mkdir "$T/g/a" "$T/g/b"
    if PATH="$STUB:$PATH" CEREMONY_ALLOW_SAME_DEVICE=1 bash "$CER" "$RS" "$T/g/out" --accounts "$T/accounts" \
         --producers "$T/producers" --media-a "$T/g/a" --media-b "$T/g/b" 2>"$T/g/err" >/dev/null; then return 1; fi
    grep -q "looks online" "$T/g/err"
  }
  stub "default via 10.0.0.1 dev eth0" "" "$LO" 0 0; guard || { echo "FAIL: IPv4 default route accepted"; exit 1; }
  stub "" "default via fe80::1 dev eth0" "$LO" 0 0; guard || { echo "FAIL: IPv6 default route accepted"; exit 1; }
  stub "" "" '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n3: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP' 0 0
  guard || { echo "FAIL: an up interface was accepted"; exit 1; }
  stub "" "" "$LO" 1 0; guard || { echo "FAIL: resolvable DNS accepted"; exit 1; }
  stub "" "" "$LO" 0 1; guard || { echo "FAIL: a failing probe was accepted (must fail closed)"; exit 1; }
  stub "" "" "$LO" 0 0; if guard; then echo "FAIL: a clean offline machine was refused"; cat "$T/g/err"; exit 1; fi
  [ -s "$T/g/out/public.json" ] || { echo "FAIL: the clean offline run did not complete"; exit 1; }
fi

# Refusals before anything is written: missing inputs, bad lists, non-empty media, same device.
if CEREMONY_ALLOW_ONLINE=1 bash "$CER" "$RS" "$T/x0" >/dev/null 2>&1; then echo "FAIL: ran without --accounts/--producers/--media"; exit 1; fi
printf 'Bad Label\n' > "$T/bad-accounts"; fails "$T/x1" --accounts "$T/bad-accounts" --producers "$T/producers" --media-a "$T/media-a" --media-b "$T/media-b"
printf 'dup\ndup\n' > "$T/dup-accounts"; fails "$T/x2" --accounts "$T/dup-accounts" --producers "$T/producers" --media-a "$T/media-a" --media-b "$T/media-b"
mkdir "$T/full"; touch "$T/full/x"; fails "$T/x3" --accounts "$T/accounts" --producers "$T/producers" --media-a "$T/full" --media-b "$T/media-b"
if CEREMONY_ALLOW_ONLINE=1 bash "$CER" "$RS" "$T/x4" --accounts "$T/accounts" --producers "$T/producers" --media-a "$T/media-a" --media-b "$T/media-b" >/dev/null 2>&1; then
  echo "FAIL: accepted two media on the same device"; exit 1
fi
[ -z "$(ls -A "$T/media-a")" ] && [ -z "$(ls -A "$T/media-b")" ] || { echo "FAIL: a refused run wrote to the media"; exit 1; }

run "$OUT" --accounts "$T/accounts" --producers "$T/producers" --media-a "$T/media-a" --media-b "$T/media-b" >/dev/null
# A second run into the same directory is refused.
mkdir "$T/media-c" "$T/media-d"
fails "$OUT" --accounts "$T/accounts" --producers "$T/producers" --media-a "$T/media-c" --media-b "$T/media-d"

# 6 release seeds + per account 5 signers and 3 guardians, each an ML-DSA-65 + secp256k1 pair.
[ "$(ls "$OUT/seeds" | wc -l | tr -d ' ')" = 38 ] || { echo "FAIL: want 38 seeds"; exit 1; }
for f in "$OUT"/seeds/*.seed "$OUT"/storage/*.key; do
  m=$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f")
  [ "$m" = 600 ] || { echo "FAIL: $f mode $m"; exit 1; }
done
for f in "$OUT"/seeds/*.seed; do [ "$(wc -c < "$f" | tr -d ' ')" = 32 ] || { echo "FAIL: $f size"; exit 1; }; done
for f in "$OUT"/storage/*.key; do grep -Eqx '[0-9a-f]{64}' "$f" || { echo "FAIL: $f is not 64 hex chars"; exit 1; }; done
[ "$(ls "$OUT/storage" | wc -l | tr -d ' ')" = 2 ] || { echo "FAIL: want 2 storage keys"; exit 1; }
# Both media hold identical, verified copies.
for m in "$T/media-a" "$T/media-b"; do
  diff -r "$OUT/seeds" "$m/seeds" >/dev/null && diff -r "$OUT/storage" "$m/storage" >/dev/null \
    || { echo "FAIL: $m copy differs"; exit 1; }
  cmp -s "$OUT/public.json" "$m/public.json" || { echo "FAIL: $m public.json differs"; exit 1; }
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
k3 = d["k3_genesis_accounts"]
assert sorted(k3) == ["test-reserve", "test-treasury"], sorted(k3)
seen = set()
for label, a in k3.items():
    assert a["mode"] == "hybrid" and a["threshold"] == 3 and a["guardian_threshold"] == 2, label
    assert a["recovery_delay_s"] == 14 * 86400, label
    assert [s["index"] for s in a["signers"]] == [1, 2, 3, 4, 5], label
    for s in a["signers"]:
        assert len(bytes.fromhex(s["pq"]["ml_dsa_65"])) == 1952
        assert len(bytes.fromhex(s["pq"]["keccak256"])) == 32
        pk = bytes.fromhex(s["classical"]["secp256k1"])
        assert len(pk) == 65 and pk[0] == 4
        assert len(bytes.fromhex(s["classical"]["keccak256"])) == 32
        addr = s["classical"]["address"]
        assert addr.startswith("0x") and len(bytes.fromhex(addr[2:])) == 20
        seen.update([s["pq"]["ml_dsa_65"], s["classical"]["secp256k1"]])
    assert [g["index"] for g in a["guardians"]] == [1, 2, 3], label
    for g in a["guardians"]:
        # Hybrid guardians: each its own ML-DSA-65 key and classical address.
        assert len(bytes.fromhex(g["pq"]["ml_dsa_65"])) == 1952
        assert len(bytes.fromhex(g["pq"]["keccak256"])) == 32
        pk = bytes.fromhex(g["classical"]["secp256k1"])
        assert len(pk) == 65 and pk[0] == 4
        assert g["classical"]["address"].startswith("0x") and len(g["classical"]["address"]) == 42
        seen.update([g["pq"]["ml_dsa_65"], g["classical"]["secp256k1"]])
# Every K3 key is distinct (no key reused across signers, guardians or accounts).
assert len(seen) == 2 * (5 * 2 + 3 * 2), len(seen)
ids = d["producer_storage_key_ids"]
assert sorted(ids) == ["bootnode-b.example", "producer-a.example"]
assert all(len(v) == 32 and int(v, 16) >= 0 for v in ids.values())
print("public.json ok")
PY
# public.json must not contain any seed or storage key.
for f in "$OUT"/seeds/*.seed; do
  h=$(xxd -p -c 64 "$f" 2>/dev/null || od -An -tx1 "$f" | tr -d ' \n')
  ! grep -q "$h" "$OUT/public.json" || { echo "FAIL: a seed leaked into public.json"; exit 1; }
done
for f in "$OUT"/storage/*.key; do
  ! grep -q "$(cat "$f")" "$OUT/public.json" || { echo "FAIL: a storage key leaked into public.json"; exit 1; }
done
echo "ceremony dry run ok"
