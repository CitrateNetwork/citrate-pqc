#!/usr/bin/env bash
# Online step after the soak key sitting (owner round 7 item 4): import the sitting's secret
# halves into the 1Password vault, verify every field by hash, and fill the op:// refs (by item
# ID) in the PUBLIC outputs file. OWNER ONLY, signed in to the 1Password CLI as the owner.
#
#   soak-op-import.sh <secret medium dir> <public outputs file> <bundler API key op:// ref>
#
#   <secret medium dir>     the ceremony directory on the TRANSFER medium (it holds op-import/,
#                           op-import.sha256 and op-import.verify.tsv). Mount it read-only.
#   <public outputs file>   soak-ceremony-outputs.json carried out on the public USB. The two
#                           vault names come from it: citrate-soak + citrate-soak-fl (practice:
#                           citrate-soak-practice + citrate-soak-fl-practice). Both must already
#                           exist and be EMPTY. The FL vault receives ONLY the two FL signer pairs
#                           and a COPY of the bundler API key.
#   <bundler API key ref>   op://<vault>/<item>/<field> of the EXISTING bundler API key item (any
#                           vault but the FL one). It is copied into the FL vault as
#                           soak-fl-bundler-api-key (field credential), because the FL host's
#                           service account reads only that vault. Copied by pipe (op read ->
#                           a 0600 template file in RAM -> op item create --template <file>,
#                           then shredded), never typed or pasted, verified by hash.
#
# Secrets move file -> `op item create --template` only: never through argv, env, the
# clipboard, chat or a log. Verification pipes `op read` straight into sha256. The script
# prints titles, counts and OK/FAIL, never a value.
#
# `op item create --template` always gets stdin from /dev/null: the real CLI (2.39, 2.43)
# refuses a template whenever stdin is not a terminal ("cannot create an item from template and
# stdin at the same time"), so a pipe (or a stdin inherited from ssh, tee or a wrapper) fails.
# The bundler key copy's template therefore goes through a file: mktemp in a tmpfs/ramfs
# directory (/dev/shm first, so a crash never leaves a key-bearing temp dir next to the public
# outputs file; the outputs file's directory only when /dev/shm is not in RAM), never on the
# medium or the public USB; shredded right after the create and on any exit. With no RAM
# directory the script refuses before anything is created.
set -euo pipefail
USAGE="usage: soak-op-import.sh <secret medium dir> <public outputs file> <bundler API key op:// ref>"
MED="${1:?$USAGE}"
OUTF="${2:?$USAGE}"
BKSRC="${3:?$USAGE}"
printf '%s' "$BKSRC" | grep -Eq '^op://[^/]+/[^/]+/[^/]+$' || { echo "refusing: the bundler API key reference is not op://<vault>/<item>/<field>" >&2; exit 1; }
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
case "$BKSRC" in "op://$FL_VAULT/"*) echo "refusing: the bundler API key source must be outside $FL_VAULT" >&2; exit 1 ;; esac
# The copied item (title, field) the outputs file expects in the FL vault.
BK_TITLE="$(python3 -c 'import json,sys; print([i["title"] for i in json.load(open(sys.argv[1]))["vault_items"] if i.get("copied")][0])' "$OUTF")"
BK_FIELD="$(python3 -c 'import json,sys; print([i["fields"][0] for i in json.load(open(sys.argv[1]))["vault_items"] if i.get("copied")][0])' "$OUTF")"
# The vault of an item, by title, from the KIT CODE (soak_outputs.item_vault), never from the
# outputs file: that file travels on the public USB and is not under op-import.sha256.
vault_of() { python3 "$HERE/soak_outputs.py" vault-of "$OUTF" "$1"; }

# The import set is the one the sitting wrote (manifest), and the outputs file names the same
# items (a practice medium never imports into the soak vault, and the reverse).
( cd "$MED/op-import" && { shasum -a 256 -c ../op-import.sha256 >/dev/null 2>&1 || sha256sum -c ../op-import.sha256 >/dev/null 2>&1; } ) \
  || { echo "refusing: op-import/ does not match op-import.sha256" >&2; exit 1; }
# REVIEWER-C2: before ANY item is created, (1) the outputs file must be byte-identical to the
# copy the sitting wrote on this (encrypted) medium, and (2) every item's vault must be the one
# the code routes it to; the FL vault gets exactly the FL signer items + the copied bundler key.
cmp -s "$OUTF" "$MED/soak-ceremony-outputs.json" \
  || { echo "refusing: $OUTF differs from the medium's soak-ceremony-outputs.json (practice vs soak, another sitting, or altered)" >&2; exit 1; }
python3 "$HERE/soak_outputs.py" check-routing "$OUTF" "$MED/op-import" \
  || { echo "refusing: item routing check failed; nothing was created" >&2; exit 1; }
# A RAM directory for the bundler key copy's template (see the header), found before anything
# is created.
in_ram() { case "$(stat -f -c %T "$1" 2>/dev/null)" in tmpfs|ramfs) return 0 ;; esac; return 1; }
RAMDIR=""
for d in /dev/shm "$(dirname "$OUTF")"; do
  if [ -d "$d" ] && [ -w "$d" ] && in_ram "$d"; then RAMDIR="$d"; break; fi
done
[ -n "$RAMDIR" ] || { echo "refusing: no tmpfs/ramfs directory for the bundler key template (/dev/shm or the outputs file's directory)" >&2; exit 1; }
BKD="" BKT=""
wipe_bkt() {
  if [ -n "$BKT" ] && [ -e "$BKT" ]; then shred -u "$BKT" 2>/dev/null || rm -f "$BKT"; fi
  if [ -n "$BKD" ] && [ -d "$BKD" ]; then rmdir "$BKD" 2>/dev/null || rm -rf "$BKD"; fi
  return 0
}
trap wipe_bkt EXIT
trap 'exit 130' INT TERM HUP

op whoami >/dev/null 2>&1 || { echo "refusing: sign in first (op signin)" >&2; exit 1; }
# The source must be readable before anything is created (its value goes to sha256 only).
op read --no-newline "$BKSRC" 2>/dev/null | sha | cut -c1-64 > /dev/null && [ "${PIPESTATUS[0]}" = 0 ] \
  || { echo "refusing: cannot read the bundler API key reference" >&2; exit 1; }
for v in "$VAULT" "$FL_VAULT"; do
  op vault get "$v" >/dev/null 2>&1 || { echo "refusing: vault $v does not exist; create it in 1Password first (runsheet)" >&2; exit 1; }
  n="$(op item list --vault "$v" --format json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
  [ "$n" = 0 ] || { echo "refusing: vault $v is not empty ($n items); a sitting imports into empty vaults" >&2; exit 1; }
done

count=0 fl=0
for f in "$MED"/op-import/*.json; do
  title="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["title"])' "$f")"
  v="$(vault_of "$title")"
  op item create --vault "$v" --template "$f" </dev/null >/dev/null
  count=$((count + 1)); [ "$v" = "$FL_VAULT" ] && fl=$((fl + 1))
done
# The bundler API key: op read -> a 0600 template file in RAM -> op item create -> shred. The
# value never enters argv, env, the terminal or a file outside RAM.
BKD="$(umask 077 && mktemp -d "$RAMDIR/soak-op-import.XXXXXXXX")"
BKT="$BKD/bundler-template.json"
( umask 077 && : > "$BKT" )
op read --no-newline "$BKSRC" | python3 -c 'import json,sys; v=sys.stdin.read(); print(json.dumps({"title": sys.argv[1], "category": "SECURE_NOTE", "tags": [sys.argv[3]], "fields": [{"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain", "value": "Copy of the bundler API key for the FL sender (BUNDLER_API_KEY in fl-pq-*.env), made by soak-op-import.sh."}, {"id": sys.argv[2], "type": "CONCEALED", "label": sys.argv[2], "value": v}]}))' "$BK_TITLE" "$BK_FIELD" "$FL_VAULT" \
  > "$BKT"
op item create --vault "$FL_VAULT" --template "$BKT" </dev/null >/dev/null
wipe_bkt; BKT="" BKD=""
count=$((count + 1)); fl=$((fl + 1))
echo "imported $count items ($((count - fl)) into $VAULT, $fl into $FL_VAULT)"
a="$(op read --no-newline "$BKSRC" | sha | cut -c1-64)"
b="$(op read --no-newline "op://$FL_VAULT/$BK_TITLE/$BK_FIELD" | sha | cut -c1-64)"
[ -n "$a" ] && [ "$a" = "$b" ] || { echo "MISMATCH: $BK_TITLE (the copy differs from its source)" >&2; exit 1; }
echo "copied $BK_TITLE: hash match"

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
