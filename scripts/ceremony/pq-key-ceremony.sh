#!/usr/bin/env bash
# The 0.6.0 post-quantum key ceremony: ONE offline scripted sitting (owner decisions 2026-12-07
# and 2026-12-08 round 3 item 9). OWNER ONLY, on an OFFLINE machine.
#
# Mints, in one sitting, every key the owner holds for 0.6.0 and the TOK1B genesis, writes two
# offline copies, and writes ONE public file to carry back online:
#   updater   Ed25519 + ML-DSA-65  (signs feed entries: release-sign update)
#   catalog   Ed25519 + ML-DSA-65  (signs the Store and Component catalogs: release-sign catalog)
#   capsule   ML-DSA-65            (signs the capsule fleet: cit-capsule-sign pack)
#   kyc       X-Wing recovery key  (citrate-identity KYC DEK escrow; services hold the public key)
#   K3        per genesis allocation account (--accounts): 5 HYBRID signers, each its own pair of
#             an ML-DSA-65 key AND a secp256k1 co-signer (both required), threshold 3; 3 HYBRID
#             guardians, each its own ML-DSA-65 + secp256k1 pair (PQAccount guardianCosigners:
#             one classical address per guardian), guardian threshold 2; recovery timelock
#             14 days (1209600 s)
#   storage   one 256-bit at-rest key per producer / validator / bootnode (--producers), for
#             CITRATE_STORAGE_KEY_FILE. Secret: it travels to its host on the offline media,
#             never online; public.json carries only a key id.
# Validators mint their own K2 (ML-DSA-65 + proof of possession); they are not in this sitting.
#
# Usage:
#   pq-key-ceremony.sh <release-sign binary> <new output dir> \
#       --accounts <file> --producers <file> --media-a <dir> --media-b <dir>
#   --accounts   one genesis allocation account label per line ([a-z][a-z0-9-]{0,47}, unique;
#                '#' comments). Labels only: no amounts. The list comes from PQ-ACCOUNTS / the
#                owner's genesis book.
#   --producers  one host name per line ([a-z0-9][a-z0-9.-]{0,62}, unique; '#' comments).
#   --media-a/-b two EMPTY directories on two SEPARATE (encrypted) offline media. Every seed and
#                storage key is copied to both and verified against its sha256 manifest. The
#                script refuses two directories on the same device.
#
#   Build release-sign BEFORE going offline, at the citrate-pqc rev Core pins, and record its
#   sha256 in the ceremony log:
#     cargo build --release --locked --example release-sign --features sign
#     sha256sum target/release/examples/release-sign
#
# Nothing here reads the network; the script refuses to run with a default route (online).
# Seeds are written owner-only (0600) in a 0700 directory, never overwritten, never printed.
set -euo pipefail

USAGE="usage: pq-key-ceremony.sh <release-sign binary> <new output dir> --accounts <file> --producers <file> --media-a <dir> --media-b <dir>"
RS="${1:?$USAGE}"
OUT="${2:?$USAGE}"
shift 2
ACCOUNTS="" PRODUCERS="" MEDIA_A="" MEDIA_B=""
while [ $# -gt 0 ]; do
  case "$1" in
    --accounts) ACCOUNTS="${2:?$USAGE}"; shift 2 ;;
    --producers) PRODUCERS="${2:?$USAGE}"; shift 2 ;;
    --media-a) MEDIA_A="${2:?$USAGE}"; shift 2 ;;
    --media-b) MEDIA_B="${2:?$USAGE}"; shift 2 ;;
    *) echo "$USAGE" >&2; exit 2 ;;
  esac
done
[ -n "$ACCOUNTS" ] && [ -n "$PRODUCERS" ] && [ -n "$MEDIA_A" ] && [ -n "$MEDIA_B" ] || { echo "$USAGE" >&2; exit 2; }

# K3 policy (owner decision 2026-12-08 round 3 item 3). Guardian threshold 2-of-3 is the lead's
# recommendation (owner to confirm); the rest is the owner's wording.
K3_SIGNERS=5
K3_THRESHOLD=3
K3_GUARDIANS=3
K3_GUARDIAN_THRESHOLD=2
K3_RECOVERY_DELAY_S=1209600 # 14 days

# One label / host per line; '#' comments and blank lines ignored; refuses a bad or repeated entry.
read_list() { # <file> <regex> <what>
  [ -f "$1" ] || { echo "not a file: $1" >&2; exit 1; }
  local out
  out="$(sed -e 's/#.*//' -e 's/[[:space:]]*$//' -e 's/^[[:space:]]*//' "$1" | grep -v '^$' || true)"
  [ -n "$out" ] || { echo "refusing: $1 lists no $3" >&2; exit 1; }
  if printf '%s\n' "$out" | grep -Ev "$2" | grep -q .; then
    echo "refusing: $1 has a malformed $3: $(printf '%s\n' "$out" | grep -Ev "$2" | head -1)" >&2; exit 1
  fi
  if [ "$(printf '%s\n' "$out" | sort | uniq -d | head -1)" != "" ]; then
    echo "refusing: $1 repeats a $3" >&2; exit 1
  fi
  printf '%s\n' "$out"
}
ACCOUNT_LIST="$(read_list "$ACCOUNTS" '^[a-z][a-z0-9-]{0,47}$' 'account label')"
PRODUCER_LIST="$(read_list "$PRODUCERS" '^[a-z0-9][a-z0-9.-]{0,62}$' 'host name')"

dev_of() { stat -c %d "$1" 2>/dev/null || stat -f %d "$1"; }
for m in "$MEDIA_A" "$MEDIA_B"; do
  [ -d "$m" ] || { echo "not a directory: $m" >&2; exit 1; }
  [ -z "$(ls -A "$m")" ] || { echo "refusing: $m is not empty" >&2; exit 1; }
done
if [ "${CEREMONY_ALLOW_SAME_DEVICE:-0}" != "1" ] && [ "$(dev_of "$MEDIA_A")" = "$(dev_of "$MEDIA_B")" ]; then
  echo "refusing: --media-a and --media-b are on the same device; use two separate media" >&2
  exit 1
fi

# Online refusal (fail closed). The machine counts as ONLINE, and the script stops, when ANY of:
#   - an IPv4 or IPv6 default route exists;
#   - a non-loopback network interface is up (Linux: any interface but lo in state UP or with
#     the UP flag; macOS: any interface but lo0 that is up with an IPv4 or non-link-local IPv6
#     address, or whose link reports "status: active");
#   - a public DNS name resolves (getent / dscacheutil, 3 s);
#   - any probe cannot run or errors (no `ip` / `route` / `ifconfig`): unknown means online.
# Pull the cable AND disable Wi-Fi/Bluetooth tethering, then run again.
online_reason() { # prints why the machine looks online; prints nothing when offline
  local os out
  os="$(uname -s)"
  if [ "$os" = Linux ]; then
    command -v ip >/dev/null 2>&1 || { echo "no 'ip' command to inspect routes (fail closed)"; return; }
    out="$(ip -4 route show default 2>&1)" || { echo "ip -4 route failed (fail closed)"; return; }
    [ -z "$out" ] || { echo "IPv4 default route: $out"; return; }
    out="$(ip -6 route show default 2>&1)" || { echo "ip -6 route failed (fail closed)"; return; }
    [ -z "$out" ] || { echo "IPv6 default route: $out"; return; }
    out="$(ip -o link show 2>&1)" || { echo "ip link failed (fail closed)"; return; }
    out="$(printf '%s\n' "$out" | awk -F': ' '$2 != "lo" && ($3 ~ /[<,]UP[,>]/ || $3 ~ /state UP/) {print $2}' | head -1)"
    [ -z "$out" ] || { echo "network interface up: $out"; return; }
  elif [ "$os" = Darwin ]; then
    out="$(route -n get default 2>/dev/null)" && [ -n "$out" ] && { echo "IPv4 default route"; return; }
    out="$(route -n get -inet6 default 2>/dev/null)" && [ -n "$out" ] && { echo "IPv6 default route"; return; }
    command -v ifconfig >/dev/null 2>&1 || { echo "no 'ifconfig' to inspect interfaces (fail closed)"; return; }
    local ifs i cfg
    ifs="$(ifconfig -u -l 2>&1)" || { echo "ifconfig -u -l failed (fail closed)"; return; }
    for i in $ifs; do
      [ "$i" = lo0 ] && continue
      cfg="$(ifconfig "$i" 2>/dev/null)" || continue
      if printf '%s\n' "$cfg" | grep -Eq '^[[:space:]]+inet [0-9]|status: active' ||
         printf '%s\n' "$cfg" | grep -E '^[[:space:]]+inet6 ' | grep -vq ' fe80:'; then
        echo "network interface up: $i"; return
      fi
    done
  else
    echo "unsupported OS $os (fail closed)"; return
  fi
  local name
  for name in example.com one.one.one.one; do
    if command -v getent >/dev/null 2>&1; then
      if (command -v timeout >/dev/null 2>&1 && timeout 3 getent ahosts "$name" || getent ahosts "$name") >/dev/null 2>&1; then
        echo "DNS resolves $name"; return
      fi
    elif command -v dscacheutil >/dev/null 2>&1; then
      if dscacheutil -q host -a name "$name" 2>/dev/null | grep -q 'address:'; then
        echo "DNS resolves $name"; return
      fi
    fi
  done
}
if [ "${CEREMONY_ALLOW_ONLINE:-0}" != "1" ]; then
  why="$(online_reason)"
  if [ -n "$why" ]; then
    echo "refusing: this machine looks online ($why). Disconnect every network, then run again." >&2
    exit 1
  fi
fi
[ -x "$RS" ] || { echo "not an executable: $RS" >&2; exit 1; }
[ ! -e "$OUT" ] || { echo "refusing: $OUT exists (a ceremony never reuses a directory)" >&2; exit 1; }
umask 077
mkdir -m 700 "$OUT"
mkdir -m 700 "$OUT/seeds"
mkdir -m 700 "$OUT/storage"

echo "release-sign sha256: $(shasum -a 256 "$RS" 2>/dev/null || sha256sum "$RS")" | tee "$OUT/ceremony.log"
date -u +"started %Y-%m-%dT%H:%M:%SZ" | tee -a "$OUT/ceremony.log"

gen() { # <alg> <name>  -> prints the hex public key
  local line
  line="$("$RS" keygen --alg "$1" "$OUT/seeds/$2.seed" | grep '^PUBKEY=')"
  echo "${line#PUBKEY=}"
}
field() { # <alg> <name> <FIELD>  -> re-derives from the seed and prints FIELD
  local line
  line="$("$RS" pubkey --alg "$1" "$OUT/seeds/$2.seed" | grep "^$3=")"
  echo "${line#"$3"=}"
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

# K3: genesis allocation accounts. Every key re-derives from its seed before it is listed.
k3_key() { # <alg> <name> -> JSON object of the public half (generated, then re-derived)
  local pk
  pk="$(gen "$1" "$2")"
  [ "$(field "$1" "$2" PUBKEY)" = "$pk" ] || { echo "MISMATCH re-deriving $2" >&2; exit 1; }
  if [ "$1" = secp256k1 ]; then
    printf '{"secp256k1": "%s", "keccak256": "%s", "address": "%s"}' \
      "$pk" "$(field "$1" "$2" KECCAK256)" "$(field "$1" "$2" ADDRESS)"
  else
    printf '{"ml_dsa_65": "%s", "keccak256": "%s"}' "$pk" "$(field "$1" "$2" KECCAK256)"
  fi
}
K3_JSON=""
for a in $ACCOUNT_LIST; do
  signers="" guardians=""
  for i in $(seq 1 "$K3_SIGNERS"); do
    pq="$(k3_key ml-dsa-65 "k3-$a-signer-$i-ml-dsa-65")"
    ec="$(k3_key secp256k1 "k3-$a-signer-$i-secp256k1")"
    signers="$signers${signers:+, }{\"index\": $i, \"pq\": $pq, \"classical\": $ec}"
  done
  for j in $(seq 1 "$K3_GUARDIANS"); do
    gpq="$(k3_key ml-dsa-65 "k3-$a-guardian-$j-ml-dsa-65")"
    gec="$(k3_key secp256k1 "k3-$a-guardian-$j-secp256k1")"
    guardians="$guardians${guardians:+, }{\"index\": $j, \"pq\": $gpq, \"classical\": $gec}"
  done
  K3_JSON="$K3_JSON${K3_JSON:+,
}    \"$a\": {\"mode\": \"hybrid\", \"threshold\": $K3_THRESHOLD, \"signers\": [$signers], \"guardian_threshold\": $K3_GUARDIAN_THRESHOLD, \"guardians\": [$guardians], \"recovery_delay_s\": $K3_RECOVERY_DELAY_S}"
done

# Producer storage keys: 32 CSPRNG bytes as 64 hex chars (the CITRATE_STORAGE_KEY_FILE format).
# Secret; only its id (a hash, no key material) goes into public.json.
STORAGE_JSON=""
for h in $PRODUCER_LIST; do
  key="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
  [ "${#key}" = 64 ] && [ "$key" != "$(printf '0%.0s' $(seq 1 64))" ] || { echo "the CSPRNG failed" >&2; exit 1; }
  ( set -o noclobber; printf '%s\n' "$key" > "$OUT/storage/$h.key" )
  chmod 600 "$OUT/storage/$h.key"
  id="$(printf 'citrate-storage-key-id/v1:%s' "$key" | (shasum -a 256 2>/dev/null || sha256sum) | cut -c1-32)"
  key=""
  STORAGE_JSON="$STORAGE_JSON${STORAGE_JSON:+,
}    \"$h\": \"$id\""
done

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
  "identity_kyc_pq_recovery_pubkey_b64": "$KYC_B64",
  "k3_genesis_accounts": {
$K3_JSON
  },
  "producer_storage_key_ids": {
$STORAGE_JSON
  }
}
JSON
chmod 644 "$OUT/public.json"
( cd "$OUT/seeds" && (shasum -a 256 *.seed 2>/dev/null || sha256sum *.seed) ) > "$OUT/seeds.sha256"
( cd "$OUT/storage" && (shasum -a 256 *.key 2>/dev/null || sha256sum *.key) ) > "$OUT/storage.sha256"

# Two offline copies on separate media, each verified against the manifests.
for m in "$MEDIA_A" "$MEDIA_B"; do
  mkdir -m 700 "$m/seeds" "$m/storage"
  cp -p "$OUT"/seeds/*.seed "$m/seeds/"
  cp -p "$OUT"/storage/*.key "$m/storage/"
  cp -p "$OUT/seeds.sha256" "$OUT/storage.sha256" "$OUT/public.json" "$m/"
  ( cd "$m/seeds" && (shasum -a 256 -c ../seeds.sha256 >/dev/null 2>&1 || sha256sum -c ../seeds.sha256 >/dev/null) ) \
    || { echo "COPY VERIFY FAILED (seeds) on $m" >&2; exit 1; }
  ( cd "$m/storage" && (shasum -a 256 -c ../storage.sha256 >/dev/null 2>&1 || sha256sum -c ../storage.sha256 >/dev/null) ) \
    || { echo "COPY VERIFY FAILED (storage) on $m" >&2; exit 1; }
  sync
  echo "copy verified: $m" | tee -a "$OUT/ceremony.log"
done
date -u +"finished %Y-%m-%dT%H:%M:%SZ" | tee -a "$OUT/ceremony.log"
echo "public.json sha256: $(shasum -a 256 "$OUT/public.json" 2>/dev/null || sha256sum "$OUT/public.json")" | tee -a "$OUT/ceremony.log"
cat <<MSG

Done. Both offline copies are written and verified ($MEDIA_A, $MEDIA_B). Next (owner):
  1. Eject both media and store them apart. Securely delete $OUT/seeds and $OUT/storage from
     this machine if it is not the signing machine.
  2. Carry ONLY $OUT/public.json (and ceremony.log) back online.
  3. Pin the public halves (SIGNING_AND_REROLL_RUNBOOK_0.6.0 section 7, "Pinning"); hand
     k3_genesis_accounts to the genesis book (PQ-ACCOUNTS PR-G).
  4. Install each storage/<host>.key on its host from the media (0600, CITRATE_STORAGE_KEY_FILE)
     at the reroll, and confirm its id against producer_storage_key_ids.
MSG
