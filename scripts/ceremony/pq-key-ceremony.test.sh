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

# ---- Soak profile (owner round 7 items 4 and 8; CEREMONY-KIT): one sitting mints EVERY soak
# role, writes the 1Password import set, and ONE public soak-ceremony-outputs.json. ----
python3 "$(dirname "$0")/test_soak_outputs.py" >/dev/null 2>&1 || { echo "FAIL: soak_outputs unit tests"; python3 "$(dirname "$0")/test_soak_outputs.py"; exit 1; }
for m in sa sb sc sd pa pb; do mkdir "$T/$m"; done
# --profile soak fixes the role list: an --accounts file is refused (no role can be left out).
fails "$T/s0" --profile soak --accounts "$T/accounts" --media-a "$T/sa" --media-b "$T/sb"
fails "$T/s0" --profile nope --media-a "$T/sa" --media-b "$T/sb"
# Refusal when online, unstubbed: on a networked CI runner / build host the real guard refuses,
# and nothing is written (no work dir, no outputs file, media untouched).
if [ "$(uname -s)" = Linux ] && [ -n "$(ip -4 route show default 2>/dev/null)$(ip -6 route show default 2>/dev/null)" ]; then
  if CEREMONY_ALLOW_SAME_DEVICE=1 bash "$CER" "$RS" "$T/s-online" --profile soak --media-a "$T/sa" --media-b "$T/sb" >/dev/null 2>"$T/s-online.err"; then
    echo "FAIL: the soak sitting ran on an online machine"; exit 1
  fi
  grep -q "looks online" "$T/s-online.err" || { echo "FAIL: online refusal did not say why"; exit 1; }
  [ ! -e "$T/s-online" ] && [ -z "$(ls -A "$T/sa")" ] || { echo "FAIL: an online refusal wrote something"; exit 1; }
fi
if [ "$(uname -s)" = Linux ] && [ -n "${STUB:-}" ]; then
  stub "default via 10.0.0.1 dev eth0" "" "$LO" 0 0
  if PATH="$STUB:$PATH" CEREMONY_ALLOW_SAME_DEVICE=1 bash "$CER" "$RS" "$T/s-stub" --profile soak --media-a "$T/sa" --media-b "$T/sb" >/dev/null 2>&1; then
    echo "FAIL: soak profile accepted an IPv4 default route"; exit 1
  fi
  [ ! -e "$T/s-stub" ] || { echo "FAIL: a refused soak run created its work dir"; exit 1; }
fi

S1="$T/soak1"; S2="$T/soak2"
run "$S1" --profile soak --media-a "$T/sa" --media-b "$T/sb" >/dev/null
run "$S2" --profile soak --media-a "$T/sc" --media-b "$T/sd" >/dev/null
grep -q "^OVERRIDE: CEREMONY_ALLOW_ONLINE=1" "$S1/ceremony.log" && grep -q "^OVERRIDE: CEREMONY_ALLOW_SAME_DEVICE=1" "$S1/ceremony.log" \
  || { echo "FAIL: a test override was not logged"; exit 1; }
# 9 single-role seeds (6 release/KYC + identity token + paymaster sponsor + KYC dedup HMAC key)
# + 15 PQAccounts x (5 signer + 3 guardian) hybrid pairs + 3 hot signers (role:InitialAttestor,
# role:FLCoordinator, role:FLCommitter: 1 signer + 3 guardian pairs each, lead decisions
# 2026-12-09T12:39:58Z and G-16) = 9 + 240 + 24 seeds; 11 storage keys.
[ "$(ls "$S1/seeds" | wc -l | tr -d ' ')" = 273 ] || { echo "FAIL: want 273 soak seeds, got $(ls "$S1/seeds" | wc -l)"; exit 1; }
[ "$(ls "$S1/storage" | wc -l | tr -d ' ')" = 11 ] || { echo "FAIL: want 11 storage keys"; exit 1; }
[ "$(ls "$S1/op-import" | wc -l | tr -d ' ')" = 28 ] || { echo "FAIL: want 28 vault item templates"; exit 1; }
# The identity host's key files (identity#87/#88): 0400, exactly the sitting's keys.
for f in kyc-dedup.key sbt-attestor-mldsa.seed sbt-attestor-secp.key; do
  m=$(stat -c %a "$S1/identity/$f" 2>/dev/null || stat -f %Lp "$S1/identity/$f"); [ "$m" = 400 ] || { echo "FAIL: identity/$f mode $m"; exit 1; }
done
cmp -s "$S1/identity/kyc-dedup.key" "$S1/seeds/kyc-dedup-hmac.seed" && \
  cmp -s "$S1/identity/sbt-attestor-mldsa.seed" "$S1/seeds/k3-role-initialattestor-signer-1-ml-dsa-65.seed" && \
  cmp -s "$S1/identity/sbt-attestor-secp.key" "$S1/seeds/k3-role-initialattestor-signer-1-secp256k1.seed" \
  || { echo "FAIL: an identity host key file is not its seed"; exit 1; }
for h in initialattestor flcoordinator flcommitter; do
  [ -e "$S1/seeds/k3-role-$h-signer-1-ml-dsa-65.seed" ] && [ ! -e "$S1/seeds/k3-role-$h-signer-2-ml-dsa-65.seed" ] \
    || { echo "FAIL: hot signer role:$h does not have exactly one signer"; exit 1; }
done
for f in "$S1"/identity/jwks-pq.json "$S1"/op-import/*.json "$S1/op-import.verify.tsv"; do
  m=$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f"); [ "$m" = 600 ] || { echo "FAIL: $f mode $m"; exit 1; }
done
m=$(stat -c %a "$S1/soak-ceremony-outputs.json" 2>/dev/null || stat -f %Lp "$S1/soak-ceremony-outputs.json")
[ "$m" = 644 ] || { echo "FAIL: outputs file mode $m"; exit 1; }
# Deterministic layout: same file tree, same outputs key order and value types, run to run.
( cd "$S1" && find . -type f | LC_ALL=C sort ) > "$T/tree1"; ( cd "$S2" && find . -type f | LC_ALL=C sort ) > "$T/tree2"
cmp -s "$T/tree1" "$T/tree2" || { echo "FAIL: the work-dir layout differs run to run"; diff "$T/tree1" "$T/tree2" | head; exit 1; }
python3 - "$S1/soak-ceremony-outputs.json" "$S2/soak-ceremony-outputs.json" "$S1/public.json" <<'PY'
import json, sys
def sk(d):
    if isinstance(d, dict): return [(k, sk(v)) for k, v in d.items()]
    if isinstance(d, list): return ["list", [sk(x) for x in d]]
    return type(d).__name__
a, b = (json.load(open(p)) for p in sys.argv[1:3])
assert sk(a) == sk(b), "outputs layout differs run to run"
assert open(sys.argv[1]).read() == json.dumps(a, indent=1, sort_keys=True) + "\n", "outputs not canonical"
assert a["ceremony_kind"] == "soak"
labels = [h["label"] for h in a["allocation"]["TOK1B_HOLDERS_JSON"]["holders"]]
assert len(labels) == 18 and labels[-1] == "producer:6", labels
assert "role:FLCoordinator" in labels and "role:FLCommitter" in labels
for h in a["allocation"]["TOK1B_HOLDERS_JSON"]["holders"]:
    want = (1, 1) if h["label"] in ("role:InitialAttestor", "role:FLCoordinator", "role:FLCommitter") else (5, 3)
    assert (len(h["signers"]), h["threshold"], len(h["guardians"]), h["guardianThreshold"]) == want + (3, 2), h["label"]
assert a["identity"]["sbt_attestor"]["account_label"] == "role:InitialAttestor"
assert len(a["identity"]["kyc_dedup_key_id"]) == 32
assert a["identity"]["pq_pin"].startswith(a["identity"]["mldsa_kid"] + ":")
assert a["release"]["core_pq_release_keys"] == json.load(open(sys.argv[3]))["core_pq_release_keys"]
seen = set()
for h in a["allocation"]["TOK1B_HOLDERS_JSON"]["holders"]:
    for k in h["signers"] + h["guardians"] + h["signerCosigners"] + h["guardianCosigners"]:
        assert k not in seen, f"a key is reused: {h['label']}"
        seen.add(k)
assert len(seen) == 15 * 16 + 3 * 8
assert a["fl"]["coordinator"]["account_label"] == "role:FLCoordinator" and a["fl"]["committer"]["account_label"] == "role:FLCommitter"
PY
# No secret byte in either public file: every seed (hex, base64, base64url), storage key and the
# identity JWK's priv are absent from soak-ceremony-outputs.json and public.json.
python3 - "$S1" <<'PY'
import base64, json, pathlib, sys
d = pathlib.Path(sys.argv[1])
pub = [(d / "soak-ceremony-outputs.json").read_text(), (d / "public.json").read_text()]
needles = []
for f in sorted((d / "seeds").glob("*.seed")):
    b = f.read_bytes()
    needles += [b.hex(), base64.b64encode(b).decode().rstrip("="), base64.urlsafe_b64encode(b).decode().rstrip("="), b.hex()[:24]]
for f in sorted((d / "storage").glob("*.key")):
    needles.append(f.read_text().strip())
needles.append(json.load(open(d / "identity" / "jwks-pq.json"))["keys"][0]["priv"])
for f in ("kyc-dedup.key", "sbt-attestor-mldsa.seed", "sbt-attestor-secp.key"):
    needles.append((d / "identity" / f).read_bytes().hex())
for n in needles:
    for text in pub:
        assert n not in text and n.upper() not in text, "a secret leaked into a public file"
print("no secret in the public files:", len(needles), "needles")
PY
# Both media carry identical, manifest-verified copies of every secret set.
for m in "$T/sa" "$T/sb"; do
  for sub in seeds storage identity op-import; do
    diff -r "$S1/$sub" "$m/$sub" >/dev/null || { echo "FAIL: $m/$sub differs"; exit 1; }
  done
  cmp -s "$S1/soak-ceremony-outputs.json" "$m/soak-ceremony-outputs.json" || { echo "FAIL: $m outputs differ"; exit 1; }
done
# Cross-check with identity's runtime (Node >= 24.7, OpenSSL 3.5 ML-DSA): the jwks-pq.json the
# sitting writes is the key Node derives from `priv`, and it signs/verifies. CI sets CEREMONY_NODE.
if [ -n "${CEREMONY_NODE:-}" ]; then
  "$CEREMONY_NODE" -e '
    const c = require("node:crypto"), fs = require("node:fs");
    const k = JSON.parse(fs.readFileSync(process.argv[1], "utf8")).keys[0];
    const priv = c.createPrivateKey({ key: k, format: "jwk" });
    const pub = c.createPublicKey(priv).export({ format: "jwk" });
    if (pub.pub !== k.pub) { console.error("FAIL: Node derives another ML-DSA-65 public key"); process.exit(1); }
    const m = Buffer.from("citrate ceremony cross-check");
    if (!c.verify(null, m, c.createPublicKey({ key: { kty: "AKP", alg: "ML-DSA-65", pub: k.pub }, format: "jwk" }), c.sign(null, m, priv))) process.exit(1);
  ' "$S1/identity/jwks-pq.json" || { echo "FAIL: identity jwks-pq.json does not load in Node"; exit 1; }
  echo "identity jwks-pq.json loads in Node $("$CEREMONY_NODE" --version)"
  # The SBT attestor seed loads in Node the way identity#87 loads it (PKCS#8 seed-only
  # ML-DSA-65) and derives the role:InitialAttestor signer's public key from public.json.
  "$CEREMONY_NODE" -e '
    const c = require("node:crypto"), fs = require("node:fs");
    const seed = fs.readFileSync(process.argv[1]);
    const der = Buffer.concat([Buffer.from("3034020100300b060960864801650304031204228020", "hex"), seed]);
    const pub = Buffer.from(c.createPrivateKey({ key: der, format: "der", type: "pkcs8" }).export({ format: "jwk" }).pub, "base64url").toString("hex");
    const want = JSON.parse(fs.readFileSync(process.argv[2], "utf8")).k3_genesis_accounts["role:InitialAttestor"].signers[0].pq.ml_dsa_65;
    if (pub !== want) { console.error("FAIL: Node derives another attestor ML-DSA-65 key from the seed"); process.exit(1); }
  ' "$S1/identity/sbt-attestor-mldsa.seed" "$S1/public.json" || { echo "FAIL: attestor seed / Node mismatch"; exit 1; }
  echo "SBT attestor seed derives the role:InitialAttestor signer key in Node"
fi
# Practice runs are marked and use a separate vault + salts (never mistaken for the soak set).
run "$T/practice" --profile soak --practice --media-a "$T/pa" --media-b "$T/pb" >/dev/null
python3 - "$T/practice/soak-ceremony-outputs.json" "$T/practice/op-import" <<'PY'
import json, pathlib, sys
o = json.load(open(sys.argv[1]))
assert o["ceremony_kind"] == "practice"
assert all(json.load(open(p))["title"].startswith("practice-") for p in pathlib.Path(sys.argv[2]).glob("*.json"))
PY
# The online import (soak-op-import.sh) against a stub `op` (no real 1Password): every item is
# created from its template file, every field verifies by hash, the op refs are filled by item
# ID, and a non-empty vault, another sitting's outputs or a tampered medium are refused.
# KIT-FIX (soak sitting 2026-12-10): the real CLI (2.39, 2.43) refuses `op item create
# --template` whenever its stdin is not a terminal or /dev/null ("cannot create an item from
# template and stdin at the same time"), so `--template /dev/stdin` fed by a pipe can never
# work. The stub refuses the same way, and every import below runs with a PIPE on stdin (as
# under ssh without a tty, `| tee`, or a wrapper), so a create that inherits it fails here too.
# The stub also records each template file's mode and file system, so the test can check the
# bundler key copy's template was a 0600 file in RAM (tmpfs) and is gone after the import.
OPD="$T/opstub"; mkdir -p "$OPD/bin" "$OPD/state"
cat > "$OPD/bin/op" <<'OPPY'
#!/usr/bin/env python3
import json, os, pathlib, secrets, stat, string, subprocess, sys
st = pathlib.Path(os.environ["OPSTUB_STATE"]); a = sys.argv[1:]
items = lambda v: [json.loads(p.read_text()) for p in sorted((st / v).glob("*.json"))] if (st / v).is_dir() else []
def arg(n): return a[a.index(n) + 1]
if a[:1] == ["whoami"]: sys.exit(0)
if a[:2] == ["vault", "get"]: sys.exit(0 if a[2] in os.environ["OPSTUB_VAULTS"].split(",") else 1)
if a[:2] == ["item", "list"]:
    v = arg("--vault"); print(json.dumps([{"id": i["id"], "title": i["title"], "vault": {"name": v}} for i in items(v)])); sys.exit(0)
if a[:2] == ["item", "create"]:
    try: m = os.fstat(0).st_mode
    except OSError: m = stat.S_IFCHR
    if "--template" in a and not stat.S_ISCHR(m):  # stdin is a pipe or a file: refused, like op 2.39/2.43
        sys.stderr.write("[ERROR] cannot create an item from template and stdin at the same time\n"); sys.exit(1)
    p = arg("--template"); r = os.stat(p)
    fs = subprocess.run(["stat", "-f", "-c", "%T", p], capture_output=True, text=True).stdout.strip()
    with open(st / "templates.log", "a") as lg: lg.write(f"{oct(r.st_mode & 0o777)}\t{fs}\t{os.path.realpath(p)}\n")
    v = arg("--vault"); t = json.load(open(p))
    t["id"] = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(26))
    (st / v).mkdir(exist_ok=True); (st / v / (t["id"] + ".json")).write_text(json.dumps(t)); sys.exit(0)
if a[:1] == ["read"]:
    _, _, v, title, field = a[-1].split("/", 4)
    for i in items(v):
        if i["title"] == title or i["id"] == title:
            for f in i["fields"]:
                if f["label"] == field: sys.stdout.write(f["value"]); sys.exit(0)
    sys.exit(1)
sys.exit(2)
OPPY
chmod +x "$OPD/bin/op"
# The bundler API key the FL vault gets a COPY of, by reference: an existing item in another vault.
srcitem() { mkdir -p "$OPD/state/Ops" && python3 -c 'import json,secrets,sys; json.dump({"id": "bk" + secrets.token_hex(12), "title": "bundler-api-key", "fields": [{"label": "credential", "type": "CONCEALED", "value": sys.argv[1]}]}, open(sys.argv[2], "w"))' "$1" "$OPD/state/Ops/src.json"; }
BKREF="op://Ops/bundler-api-key/credential"
opimp() { printf 'stdin is a pipe\n' | PATH="$OPD/bin:$PATH" OPSTUB_STATE="$OPD/state" OPSTUB_VAULTS="citrate-soak,citrate-soak-practice,citrate-soak-fl,citrate-soak-fl-practice" bash "$(dirname "$0")/soak-op-import.sh" "$@"; }
# The stub refuses a template create with a pipe on stdin, and accepts one with /dev/null.
mkdir -p "$OPD/probe"; printf '{"title":"probe","fields":[]}' > "$OPD/probe/t.json"
if printf x | OPSTUB_STATE="$OPD/probe" "$OPD/bin/op" item create --vault v --template "$OPD/probe/t.json" 2>"$OPD/probe/err"; then echo "FAIL: the stub op accepted a template with a pipe on stdin"; exit 1; fi
grep -q "cannot create an item from template and stdin at the same time" "$OPD/probe/err" || { echo "FAIL: stub op refusal text"; exit 1; }
OPSTUB_STATE="$OPD/probe" "$OPD/bin/op" item create --vault v --template "$OPD/probe/t.json" </dev/null || { echo "FAIL: the stub op refused a template with stdin from /dev/null"; exit 1; }
rm -rf "$OPD/probe"
mkdir "$T/pubusb"; cp "$T/practice/soak-ceremony-outputs.json" "$T/pubusb/"
BKVAL="test-bundler-key-$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')"; srcitem "$BKVAL"
# REVIEWER-C2: a misrouted outputs file (a reserve's seeds sent to the FL vault) is refused
# BEFORE any item is created, even when the medium's copy is altered the same way; and an
# outputs file that differs from the medium's copy is refused too.
mkdir -p "$T/misroute"; cp -rp "$T/pa/." "$T/misroute/"; chmod -R u+w "$T/misroute"
python3 - "$T/misroute/soak-ceremony-outputs.json" <<'PY'
import json, sys
o = json.load(open(sys.argv[1]))
next(i for i in o["vault_items"] if i["title"] == "practice-soak-k3-reserve-a")["vault"] = "citrate-soak-fl-practice"
open(sys.argv[1], "w").write(json.dumps(o, indent=1, sort_keys=True) + "\n")
PY
if opimp "$T/misroute" "$T/misroute/soak-ceremony-outputs.json" "$BKREF" >"$T/misroute.log" 2>&1; then echo "FAIL: a misrouted outputs file was imported"; exit 1; fi
grep -q "refusing" "$T/misroute.log" || { echo "FAIL: misroute refusal did not say why"; cat "$T/misroute.log"; exit 1; }
[ -z "$(ls "$OPD/state" | grep -v '^Ops$')" ] || { echo "FAIL: a misrouted import created items"; exit 1; }
if opimp "$T/pa" "$T/misroute/soak-ceremony-outputs.json" "$BKREF" >/dev/null 2>&1; then echo "FAIL: an outputs file unlike the medium copy was imported"; exit 1; fi
[ -z "$(ls "$OPD/state" | grep -v '^Ops$')" ] || { echo "FAIL: a refused import created items"; exit 1; }
if opimp "$T/pa" "$T/pubusb/soak-ceremony-outputs.json" >/dev/null 2>&1; then echo "FAIL: import ran without the bundler key reference"; exit 1; fi
if opimp "$T/pa" "$T/pubusb/soak-ceremony-outputs.json" "op://citrate-soak-fl-practice/x/credential" >/dev/null 2>&1; then echo "FAIL: a bundler key source inside the FL vault was accepted"; exit 1; fi
[ -z "$(ls "$OPD/state" | grep -v '^Ops$')" ] || { echo "FAIL: a refused import created items"; exit 1; }
# No tmpfs/ramfs directory for the bundler key template (`stat -f` stubbed to report ext4):
# refused before any item is created.
mkdir -p "$OPD/nostat"; printf '#!/bin/sh\n[ "$1" = -f ] && { echo ext2/ext3; exit 0; }\nexec %s "$@"\n' "$(command -v stat)" > "$OPD/nostat/stat"; chmod +x "$OPD/nostat/stat"
if PATH="$OPD/nostat:$PATH" opimp "$T/pa" "$T/pubusb/soak-ceremony-outputs.json" "$BKREF" >"$T/noram.log" 2>&1; then echo "FAIL: imported with no RAM directory for the bundler key template"; exit 1; fi
grep -q "refusing: no tmpfs/ramfs directory" "$T/noram.log" || { echo "FAIL: no-RAM refusal did not say why"; cat "$T/noram.log"; exit 1; }
[ -z "$(ls "$OPD/state" | grep -v '^Ops$')" ] || { echo "FAIL: a refused import (no RAM dir) created items"; exit 1; }
opimp "$T/pa" "$T/pubusb/soak-ceremony-outputs.json" "$BKREF" > "$T/opimp.log" 2>&1 || { echo "FAIL: import"; cat "$T/opimp.log"; exit 1; }
grep -q "imported 29 items (26 into citrate-soak-practice, 3 into citrate-soak-fl-practice)" "$T/opimp.log" || { echo "FAIL: import count"; cat "$T/opimp.log"; exit 1; }
grep -q "copied practice-soak-fl-bundler-api-key: hash match" "$T/opimp.log" || { echo "FAIL: bundler key copy not verified"; exit 1; }
! grep -q "$BKVAL" "$T/opimp.log" || { echo "FAIL: the import printed the bundler key"; exit 1; }
grep -q "verified 284 fields, 0 mismatched" "$T/opimp.log" || { echo "FAIL: import verification"; cat "$T/opimp.log"; exit 1; }
# Every template op read was a 0600 file; the bundler key copy's template was in RAM (tmpfs or
# ramfs, never the medium or the public USB) and is removed after the import.
[ "$(wc -l < "$OPD/state/templates.log" | tr -d ' ')" = 29 ] || { echo "FAIL: want 29 template creates"; cat "$OPD/state/templates.log"; exit 1; }
! cut -f1 "$OPD/state/templates.log" | grep -vqx '0o600' || { echo "FAIL: a template was not mode 0600"; cat "$OPD/state/templates.log"; exit 1; }
bkt="$(grep -v "/op-import/" "$OPD/state/templates.log")"
[ "$(printf '%s\n' "$bkt" | grep -c .)" = 1 ] || { echo "FAIL: want exactly one template outside op-import/"; exit 1; }
case "$(printf '%s' "$bkt" | cut -f2)" in tmpfs|ramfs) ;; *) echo "FAIL: the bundler key template was not in RAM: $bkt"; exit 1 ;; esac
case "$(printf '%s' "$bkt" | cut -f3)" in "$T/pa"/*|"$T/pubusb"/*) echo "FAIL: the bundler key template was on the medium or the public USB"; exit 1 ;; esac
[ ! -e "$(printf '%s' "$bkt" | cut -f3)" ] && [ ! -e "$(dirname "$(printf '%s' "$bkt" | cut -f3)")" ] || { echo "FAIL: the bundler key template (or its dir) was left behind"; exit 1; }
# The FL vault holds exactly the two FL signer pairs and nothing else; no FL signer value is in
# the main vault (REVIEWER-C2: the FL host's service account is scoped to the FL vault alone).
python3 - "$OPD/state" "$T/practice/seeds" <<'PY'
import json, pathlib, sys
st, seeds = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
fl = {(seeds / f"k3-role-fl{r}-signer-1-{a}.seed").read_bytes().hex() for r in ("coordinator", "committer") for a in ("ml-dsa-65", "secp256k1")}
vals = lambda v: [f["value"] for p in sorted((st / v).glob("*.json")) for f in json.loads(p.read_text())["fields"] if f.get("type") == "CONCEALED"]
fl_items = sorted(json.loads(p.read_text())["title"] for p in (st / "citrate-soak-fl-practice").glob("*.json"))
assert fl_items == ["practice-soak-fl-bundler-api-key", "practice-soak-fl-committer-signer", "practice-soak-fl-coordinator-signer"], fl_items
bk = json.loads((st / "Ops" / "src.json").read_text())["fields"][0]["value"]
assert sorted(vals("citrate-soak-fl-practice")) == sorted(fl | {bk}), "the FL vault holds something other than the FL signer pairs + the bundler key copy"
assert not fl & set(vals("citrate-soak-practice")), "an FL signer is in the main vault"
print("FL vault: exactly the two FL signer pairs + the bundler API key copy")
PY
python3 - "$T/pubusb/soak-ceremony-outputs.json" "$T/opimp.log" "$T/practice" <<'PY'
import json, pathlib, re, sys
o = json.load(open(sys.argv[1]))
assert re.fullmatch(r"op://citrate-soak-practice/[a-z0-9]{26}/jwks_pq_json", o["op"]["identity_mldsa_token"])
assert re.fullmatch(r"op://citrate-soak-practice/[a-z0-9]{26}/ml_dsa_65_seed", o["op"]["aa_sponsor_signer"])
assert all(re.fullmatch(r"[a-z0-9]{26}", i["id"]) for i in o["vault_items"])
log = open(sys.argv[2]).read()
for f in pathlib.Path(sys.argv[3], "seeds").glob("*.seed"):
    assert f.read_bytes().hex() not in log, "the import printed a secret"
PY
if opimp "$T/pa" "$T/pubusb/soak-ceremony-outputs.json" "$BKREF" >/dev/null 2>&1; then echo "FAIL: imported twice into one vault"; exit 1; fi
# A missing FL vault refuses before any item is created.
rm -rf "$OPD/state"/*
srcitem "$BKVAL"
if PATH="$OPD/bin:$PATH" OPSTUB_STATE="$OPD/state" OPSTUB_VAULTS="citrate-soak,citrate-soak-practice" bash "$(dirname "$0")/soak-op-import.sh" "$T/pa" "$T/practice/soak-ceremony-outputs.json" "$BKREF" >/dev/null 2>&1; then
  echo "FAIL: imported without the dedicated FL vault"; exit 1
fi
[ -z "$(ls "$OPD/state" | grep -v '^Ops$')" ] || { echo "FAIL: a refused import (no FL vault) created items"; exit 1; }
if opimp "$T/pa" "$S1/soak-ceremony-outputs.json" "$BKREF" >/dev/null 2>&1; then echo "FAIL: a practice medium imported under soak outputs"; exit 1; fi
rm -rf "$OPD/state"/*; srcitem "$BKVAL"; f1="$(ls "$T/pb/op-import"/*.json | head -1)"; chmod u+w "$f1"; printf ' ' >> "$f1"
if opimp "$T/pb" "$T/practice/soak-ceremony-outputs.json" "$BKREF" >/dev/null 2>&1; then echo "FAIL: a tampered medium was imported"; exit 1; fi
[ -z "$(ls "$OPD/state" | grep -v '^Ops$')" ] || { echo "FAIL: a refused import created items"; exit 1; }
# REVIEWER-C2 (pqc#32): the bundler key template goes to /dev/shm FIRST, so a crash can never
# leave a key-bearing temp dir next to the public outputs file; the outputs file's directory is
# only the fallback when /dev/shm is not tmpfs/ramfs. `stat -f` is stubbed per path.
mkstat() { # <dir> <fs reported for /dev/shm> <fs reported for every other path>
  mkdir -p "$1"
  printf '#!/bin/sh\nif [ "$1" = -f ]; then for p; do :; done; case "$p" in /dev/shm|/dev/shm/*) echo %s ;; *) echo %s ;; esac; exit 0; fi\nexec %s "$@"\n' "$2" "$3" "$(command -v stat)" > "$1/stat"
  chmod +x "$1/stat"
}
bkpath() { grep -v "/op-import/" "$OPD/state/templates.log" | cut -f3; }
mkdir -p "$T/ramout"; cp "$T/practice/soak-ceremony-outputs.json" "$T/ramout/"
# Both /dev/shm and the outputs dir in RAM: /dev/shm wins.
mkstat "$OPD/allram" tmpfs tmpfs; rm -rf "$OPD/state"/*; srcitem "$BKVAL"
PATH="$OPD/allram:$PATH" opimp "$T/pa" "$T/ramout/soak-ceremony-outputs.json" "$BKREF" >"$T/shmfirst.log" 2>&1 || { echo "FAIL: import (all RAM)"; cat "$T/shmfirst.log"; exit 1; }
case "$(bkpath)" in /dev/shm/*) ;; *) echo "FAIL: the bundler key template was not in /dev/shm though /dev/shm is RAM: $(bkpath)"; exit 1 ;; esac
[ ! -e "$(bkpath)" ] && [ -z "$(ls -A "$T/ramout" | grep -vx 'soak-ceremony-outputs.json\|op-items.json')" ] || { echo "FAIL: a template or temp dir was left behind (all RAM)"; exit 1; }
# /dev/shm not RAM, the outputs dir in RAM: the fallback, still removed after.
mkstat "$OPD/noshm" ext2/ext3 tmpfs; rm -rf "$OPD/state"/*; srcitem "$BKVAL"; cp "$T/practice/soak-ceremony-outputs.json" "$T/ramout/"
PATH="$OPD/noshm:$PATH" opimp "$T/pa" "$T/ramout/soak-ceremony-outputs.json" "$BKREF" >"$T/shmfallback.log" 2>&1 || { echo "FAIL: import (fallback)"; cat "$T/shmfallback.log"; exit 1; }
case "$(bkpath)" in "$T/ramout"/*) ;; *) echo "FAIL: the fallback did not use the outputs dir: $(bkpath)"; exit 1 ;; esac
[ ! -e "$(bkpath)" ] && [ -z "$(ls -A "$T/ramout" | grep -vx 'soak-ceremony-outputs.json\|op-items.json')" ] || { echo "FAIL: a template or temp dir was left behind (fallback)"; exit 1; }
echo "soak sitting dry run ok"
echo "ceremony dry run ok"
