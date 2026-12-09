#!/usr/bin/env bash
# Online step after the soak key sitting (owner round 7 item 4): import the sitting's secret
# halves into the 1Password vault, verify every field by hash, and fill the op:// refs (by item
# ID) in the PUBLIC outputs file. OWNER ONLY, signed in to the 1Password CLI as the owner.
#
#   soak-op-import.sh <secret medium dir> <public outputs file>
#
#   <secret medium dir>     the ceremony directory on the TRANSFER medium (it holds op-import/,
#                           op-import.sha256 and op-import.verify.tsv). Mount it read-only.
#   <public outputs file>   soak-ceremony-outputs.json carried out on the public USB. The two
#                           vault names come from it: citrate-soak + citrate-soak-fl (practice:
#                           citrate-soak-practice + citrate-soak-fl-practice). Both must already
#                           exist and be EMPTY. The FL vault receives ONLY the two FL signer pairs.
#
# Secrets move file -> `op item create --template` only: never through argv, env, the
# clipboard, chat or a log. Verification pipes `op read` straight into sha256. The script
# prints titles, counts and OK/FAIL, never a value.
set -euo pipefail
USAGE="usage: soak-op-import.sh <secret medium dir> <public outputs file>"
MED="${1:?$USAGE}"
OUTF="${2:?$USAGE}"
HERE="$(cd "$(dirname "$0")" && pwd)"
sha() { shasum -a 256 2>/dev/null || sha256sum; }

[ -d "$MED/op-import" ] && [ -f "$MED/op-import.sha256" ] && [ -f "$MED/op-import.verify.tsv" ] \
  || { echo "refusing: $MED is not a soak ceremony medium (op-import/, op-import.sha256, op-import.verify.tsv)" >&2; exit 1; }
[ -f "$OUTF" ] || { echo "not a file: $OUTF" >&2; exit 1; }
command -v op >/dev/null 2>&1 || { echo "refusing: the 1Password CLI (op) is not installed" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "refusing: python3 is required" >&2; exit 1; }

# Two vaults (REVIEWER-C2): the main soak vault, and a DEDICATED FL vault that holds only the
# two FL signer pairs (the FL host's service account is scoped to it alone).
VAULT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["vaults"]["main"])' "$OUTF")"
FL_VAULT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["vaults"]["fl"])' "$OUTF")"
case "$VAULT:$FL_VAULT" in
  citrate-soak:citrate-soak-fl|citrate-soak-practice:citrate-soak-fl-practice) ;;
  *) echo "refusing: unexpected vaults $VAULT / $FL_VAULT" >&2; exit 1 ;;
esac
# The vault of an item, by title, from the outputs file (the kit decides it, never this script).
vault_of() { python3 -c 'import json,sys; m={i["title"]: i["vault"] for i in json.load(open(sys.argv[1]))["vault_items"]}; print(m[sys.argv[2]])' "$OUTF" "$1"; }

# The import set is the one the sitting wrote (manifest), and the outputs file names the same
# items (a practice medium never imports into the soak vault, and the reverse).
( cd "$MED/op-import" && { shasum -a 256 -c ../op-import.sha256 >/dev/null 2>&1 || sha256sum -c ../op-import.sha256 >/dev/null 2>&1; } ) \
  || { echo "refusing: op-import/ does not match op-import.sha256" >&2; exit 1; }
python3 - "$OUTF" "$MED/op-import" <<'PY'
import json, pathlib, sys
o = json.load(open(sys.argv[1]))
want = sorted(i["title"] for i in o["vault_items"])
got = sorted(json.load(open(p))["title"] for p in pathlib.Path(sys.argv[2]).glob("*.json"))
if want != got:
    sys.exit("refusing: the medium's items are not the ones the outputs file names (practice vs soak, or another sitting)")
PY

op whoami >/dev/null 2>&1 || { echo "refusing: sign in first (op signin)" >&2; exit 1; }
for v in "$VAULT" "$FL_VAULT"; do
  op vault get "$v" >/dev/null 2>&1 || { echo "refusing: vault $v does not exist; create it in 1Password first (runsheet)" >&2; exit 1; }
  n="$(op item list --vault "$v" --format json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
  [ "$n" = 0 ] || { echo "refusing: vault $v is not empty ($n items); a sitting imports into empty vaults" >&2; exit 1; }
done

count=0 fl=0
for f in "$MED"/op-import/*.json; do
  title="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["title"])' "$f")"
  v="$(vault_of "$title")"
  op item create --vault "$v" --template "$f" >/dev/null
  count=$((count + 1)); [ "$v" = "$FL_VAULT" ] && fl=$((fl + 1))
done
echo "imported $count items ($((count - fl)) into $VAULT, $fl into $FL_VAULT)"

ok=0 bad=0
while IFS="$(printf '\t')" read -r title fld want; do
  [ -n "$title" ] || continue
  got="$(op read --no-newline "op://$(vault_of "$title")/$title/$fld" | sha | cut -c1-64)"
  if [ "$got" = "$want" ]; then ok=$((ok + 1)); else bad=$((bad + 1)); echo "MISMATCH: $title/$fld" >&2; fi
done < "$MED/op-import.verify.tsv"
echo "verified $ok fields, $bad mismatched"
[ "$bad" = 0 ] || { echo "STOP: do not wipe the transfer medium; re-import after deleting the vault items" >&2; exit 1; }

LIST="$(dirname "$OUTF")/op-items.json"
{ op item list --vault "$VAULT" --format json; op item list --vault "$FL_VAULT" --format json; } \
  | python3 -c 'import json,sys; d=json.JSONDecoder(); s=sys.stdin.read().strip(); out=[]
while s:
    v, i = d.raw_decode(s); out += v; s = s[i:].strip()
print(json.dumps(out))' > "$LIST"
python3 "$HERE/soak_outputs.py" fill-op-refs "$OUTF" "$LIST"
echo "done: $OUTF now carries op:// refs by item ID. Wipe the transfer medium next (runsheet step)."
