#!/usr/bin/env bash
# Fails when a vendored vector file's SHA-256 differs from the "Vendored SHA-256"
# column of vectors/SOURCES.md (a vector file is never edited by hand), or when a
# file under vectors/ has no row.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
import hashlib, pathlib, re, sys
rows = {}
for line in pathlib.Path("vectors/SOURCES.md").read_text().splitlines():
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    if len(cells) == 6 and cells[0].startswith("`") and "/" in cells[0]:
        path = cells[0].strip("`")
        up = re.search(r"[0-9a-f]{64}", cells[4])
        ven = re.search(r"[0-9a-f]{64}", cells[5])
        want = ven.group(0) if ven else (up.group(0) if up and "same" in cells[5] else None)
        if want is None:
            sys.exit(f"SOURCES.md row for {path} has no SHA-256")
        rows[path] = want
bad = 0
files = sorted(p for p in pathlib.Path("vectors").rglob("*") if p.is_file() and p.name != "SOURCES.md")
for p in files:
    rel = str(p.relative_to("vectors"))
    got = hashlib.sha256(p.read_bytes()).hexdigest()
    if rel not in rows:
        print(f"no SOURCES.md row: vectors/{rel}"); bad += 1
    elif rows[rel] != got:
        print(f"SHA-256 mismatch: vectors/{rel} {got} != {rows[rel]}"); bad += 1
for rel in rows:
    if not pathlib.Path("vectors", rel).is_file():
        print(f"SOURCES.md row without a file: vectors/{rel}"); bad += 1
if bad:
    sys.exit(1)
print(f"{len(files)} vector files match vectors/SOURCES.md")
PY
