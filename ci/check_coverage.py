#!/usr/bin/env python3
"""L9-WP19 assurance ratchet, part 1: every public function of citrate-pqc has a vector test
and a property test, and the crate source passes the crypto lint rules.

    python3 ci/check_coverage.py            # exit 0 clean, 1 with one line per finding
    python3 ci/check_coverage.py --list     # print the coverage table
    python3 ci/check_coverage.py --root DIR # check another tree (the self-test uses this)

Coverage. A public function is every `pub fn` / `pub async fn` (not `pub(crate)`) in the public
modules (src/kem.rs, envelope.rs, sym.rs, sig.rs, release.rs, jws.rs, channel.rs, channel_async.rs). `hazmat` is
excluded: it is the test-only hook those vector tests drive (feature `hazmat`), not API.
- A *vector test* is a file under tests/ that reads a vendored vector (`read_vector(`, see
  vectors/SOURCES.md) or a committed golden format fixture (`read_golden(`, golden/).
- A *property test* is a file under tests/ with a `proptest!` block.
A function is covered by a file when the file names it: `module::name` or `Type::name` for an
associated function, `.name(` in a file that also names `Type` for a method, or `name(` after a
`use` of the module for a free function. This is a tripwire over names, not a proof of what the
test asserts; review still reads the tests. A function with no vector or property test anywhere
fails, unless ci/coverage-exceptions.toml lists it for that kind with a reason.

Lint (each rule names the line):
- L1  no `==` / `!=` on a value named like a secret, tag, key, MAC or shared secret (use
      `subtle::ConstantTimeEq`);
- L2  no `#[derive(Debug)]` on a type whose name contains Secret, Key or Seed (other than a
      Public* type): such a type gets a hand-written Debug that redacts the bytes;
- L3  no `aes_gcm_siv` and no `blake3::derive_key` (federation profile P-AEAD, P-KDF).
"""
from __future__ import annotations

import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
PUBLIC_MODULES = ["kem", "envelope", "sym", "sig", "release", "jws", "channel", "channel_async"]
KINDS = ("vector", "property")

PUB_FN = re.compile(r"^(?P<indent>\s*)pub (?:const )?(?:async )?(?:unsafe )?fn (?P<name>[a-z_][a-z0-9_]*)\b")
IMPL = re.compile(r"^(?P<indent>\s*)impl(?:<[^>]*>)?\s+(?:[A-Za-z0-9_:<>, ]+\s+for\s+)?(?P<ty>[A-Z][A-Za-z0-9_]*)")


IDENT_CHAR = re.compile(r"[A-Za-z0-9_]")


def code_view(text: str) -> list[str]:
    """The source split into lines with comments removed and the contents of string, raw-string,
    byte-string, char and byte literals blanked (the quotes stay). Line count and numbering are
    kept, so a literal or block comment that spans lines leaves blank lines behind.

    Brace counting, `pub fn` matching and the lint all read this view, so a `{` or `}` or `==`
    inside a literal or comment never changes what is checked (reviewer-H @5feffa2).
    """
    out: list[str] = []
    i, n = 0, len(text)
    comment_depth = 0  # nested /* */ depth
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if comment_depth:
            if c == "*" and nxt == "/":
                comment_depth -= 1
                i += 2
            elif c == "/" and nxt == "*":
                comment_depth += 1
                i += 2
            else:
                if c == "\n":
                    out.append(c)
                i += 1
            continue
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and nxt == "*":
            comment_depth = 1
            i += 2
            continue
        prev_ident = i > 0 and IDENT_CHAR.match(text[i - 1]) is not None
        # raw strings: r"..", r#".."#, br#".."#
        m = None if prev_ident else re.compile(r"b?r(#*)\"").match(text, i)
        if m:
            close = '"' + m.group(1)
            j = text.find(close, m.end())
            j = n if j < 0 else j
            out.append(text[i : m.end()])
            out.append(re.sub(r"[^\n]", " ", text[m.end() : j]))
            out.append(close)
            i = j + len(close)
            continue
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append('"' + re.sub(r"[^\n]", " ", text[i + 1 : j]) + '"')
            i = j + 1
            continue
        if c == "'":
            # char literal ('x', '\n', '\u{7b}', '{') or a lifetime / label ('a)
            if nxt == "\\":
                j = text.find("'", i + 3)  # an escape is at least two chars, so a quoted quote is skipped
                if j >= 0:
                    out.append("' '")
                    i = j + 1
                    continue
            elif i + 2 < n and text[i + 2] == "'" and nxt != "\n":
                out.append("' '")
                i += 3
                continue
        out.append(c)
        i += 1
    return "".join(out).split("\n")


def non_test_lines(lines: list[str]) -> list[tuple[int, str, str]]:
    """(line number, code view of the line, raw line) for every line outside a `#[cfg(test)]` item.

    The skip covers exactly the item the attribute applies to: a block item (`mod tests {`,
    `fn helper() {`, `impl ... {`) up to its matching closing brace, or a one-line item (`const`,
    `use`, ...) up to its `;`. Code after it is checked again. Braces are counted on the code
    view, so literals and comments cannot move the end of the item.

    Only the exact attribute `#[cfg(test)]` marks a test item. `#[cfg(any(test, ...))]` and
    `#[cfg(all(test, ...))]` items are checked as production code: that is fail-closed (a false
    finding at worst, never a hidden one).
    """
    out: list[tuple[int, str, str]] = []
    skipping = False  # inside a cfg(test) item
    depth = 0  # brace depth inside that item
    seen_open = False
    pending = False  # saw #[cfg(test)], the item has not started yet
    view = code_view("\n".join(lines))
    for n, raw in enumerate(lines, 1):
        line = view[n - 1]
        attr = None if skipping or pending else re.match(r"^\s*#\[cfg\(test\)\]", line)
        if attr:
            pending = True
            line = line[attr.end() :]  # an item on the same line starts here
            if not line.strip():
                continue
        if pending:
            if not line.strip() or re.match(r"^\s*#\[", line):
                continue  # blank lines and further attributes belong to the same item
            pending, skipping, depth, seen_open = False, True, 0, False
        if skipping:
            depth += line.count("{") - line.count("}")
            seen_open = seen_open or "{" in line
            if (seen_open and depth <= 0) or (not seen_open and line.rstrip().endswith(";")):
                skipping = False
            continue
        out.append((n, line, raw))
    return out


def public_modules() -> list[str]:
    """The `pub mod` names in src/lib.rs, minus `hazmat`; each must be in PUBLIC_MODULES."""
    lib = ROOT / "src" / "lib.rs"
    if not lib.exists():
        return PUBLIC_MODULES
    mods = re.findall(r"^\s*pub mod ([a-z_][a-z0-9_]*)\s*;", lib.read_text(), re.M)
    return [m for m in mods if m != "hazmat"]


def public_fns(module: str) -> list[tuple[str, str | None, int]]:
    """(name, impl type or None, line) for each public fn of src/<module>.rs."""
    path = ROOT / "src" / f"{module}.rs"
    out: list[tuple[str, str | None, int]] = []
    impl_stack: list[tuple[int, str]] = []  # (indent, type)
    for n, line, _raw in non_test_lines(path.read_text().splitlines()):
        m = IMPL.match(line)
        if m and line.rstrip().endswith("{"):
            impl_stack.append((len(m.group("indent")), m.group("ty")))
            continue
        if impl_stack and re.match(r"^\s*\}\s*$", line):
            indent = len(line) - len(line.lstrip())
            if indent == impl_stack[-1][0]:
                impl_stack.pop()
            continue
        m = PUB_FN.match(line)
        if m:
            ty = impl_stack[-1][1] if impl_stack and len(m.group("indent")) > impl_stack[-1][0] else None
            out.append((m.group("name"), ty, n))
    return out


def test_files() -> dict[str, list[tuple[pathlib.Path, str]]]:
    files: dict[str, list[tuple[pathlib.Path, str]]] = {k: [] for k in KINDS}
    for p in sorted((ROOT / "tests").rglob("*.rs")):
        text = p.read_text()
        if "read_vector(" in text or "read_golden(" in text:
            if p.name != "mod.rs":
                files["vector"].append((p, text))
        if "proptest!" in text:
            files["property"].append((p, text))
    return files


def names_fn(text: str, module: str, name: str, ty: str | None) -> bool:
    if ty is not None:
        if re.search(rf"\b{ty}::{name}\b", text):
            return True
        return bool(re.search(rf"\b{ty}\b", text) and re.search(rf"\.{name}\s*\(", text))
    if re.search(rf"\b{module}::{name}\b", text):
        return True
    imported = re.search(rf"\buse\s+citrate_pqc::(?:\{{[^}}]*\b{module}\b[^}}]*\}}|{module}\b)", text)
    return bool(imported and re.search(rf"(?<![.\w]){name}\s*\(", text))


def load_exceptions() -> dict[tuple[str, str], str]:
    path = ROOT / "ci" / "coverage-exceptions.toml"
    if not path.exists():
        return {}
    data = tomllib.loads(path.read_text())
    out: dict[tuple[str, str], str] = {}
    for row in data.get("exception", []):
        fn, kind, reason = row.get("fn", ""), row.get("kind", ""), row.get("reason", "").strip()
        if kind not in KINDS or not fn or len(reason) < 20:
            sys.exit(f"coverage-exceptions.toml: bad row {row!r} (fn, kind vector|property, reason >= 20 chars)")
        out[(fn, kind)] = reason
    return out


def coverage(list_table: bool) -> tuple[list[str], int]:
    files = test_files()
    exceptions = load_exceptions()
    used: set[tuple[str, str]] = set()
    findings: list[str] = []
    for module in public_modules():
        if module not in PUBLIC_MODULES:
            findings.append(
                f"src/lib.rs: pub mod {module} is public API but not in PUBLIC_MODULES of ci/check_coverage.py"
            )
    for module in PUBLIC_MODULES:
        for name, ty, line in public_fns(module):
            fq = f"{module}::{ty + '::' if ty else ''}{name}"
            row = []
            for kind in KINDS:
                hits = [p.name for p, t in files[kind] if names_fn(t, module, name, ty)]
                if hits:
                    row.append(f"{kind}={','.join(hits)}")
                elif (fq, kind) in exceptions:
                    used.add((fq, kind))
                    row.append(f"{kind}=EXCEPTION")
                else:
                    row.append(f"{kind}=MISSING")
                    findings.append(f"src/{module}.rs:{line}: {fq} has no {kind} test")
            if list_table:
                print(f"{fq:48} {'  '.join(row)}")
    for key in sorted(set(exceptions) - used):
        findings.append(f"ci/coverage-exceptions.toml: stale exception {key[0]} ({key[1]}): it is covered now or no longer exists; remove the row")
    return findings, len(used)


# snake_case value names only: UPPER_CASE constants (REKEY_INTERVAL) and CamelCase types are not
# secrets.
SECRETISH = r"[a-z0-9_]*(?:secret|tag|mac|shared|ss|sk|seed|key|dek|kek)[a-z0-9_]*"
L1 = re.compile(rf"(?:(?<![A-Za-z0-9_]){SECRETISH}\b(?:\.[a-z_]+\(\))*\s*[!=]=)|(?:[!=]=\s*&?(?<![A-Za-z0-9_]){SECRETISH}\b)")
L1_OK = re.compile(r"\.len\(\)|_len\b|_LEN\b|\bkind\b|\balg\b|\bversion\b|\bver\b|\bNone\b|\bSome\b|\b\d+\b|\[\d+\]|::[A-Z]")


def lint() -> list[str]:
    findings: list[str] = []
    for p in sorted((ROOT / "src").rglob("*.rs")):
        rel = p.relative_to(ROOT)
        lines = p.read_text().splitlines()
        for n, line, _raw in non_test_lines(lines):
            if "aes_gcm_siv" in line or re.search(r"blake3::derive_key", line):
                findings.append(f"{rel}:{n}: L3 aes_gcm_siv / blake3::derive_key is not written by new code (P-AEAD, P-KDF)")
            if ("==" in line or "!=" in line) and L1.search(line) and not L1_OK.search(line):
                findings.append(f"{rel}:{n}: L1 `==`/`!=` on a secret-named value; use subtle::ConstantTimeEq: {line.strip()}")
            if re.match(r"^\s*#\[derive\([^)]*\bDebug\b", line):
                for nxt in lines[n : n + 6]:
                    m = re.match(r"^\s*pub(?:\([a-z]+\))?\s+(?:struct|enum)\s+([A-Za-z0-9_]+)", nxt)
                    if m:
                        if re.search(r"Secret|Key|Seed", m.group(1)) and not m.group(1).startswith("Public"):
                            findings.append(f"{rel}:{n}: L2 #[derive(Debug)] on {m.group(1)}; write a redacting Debug impl")
                        break
    return findings


def main(argv: list[str]) -> int:
    global ROOT
    if "--root" in argv:
        ROOT = pathlib.Path(argv[argv.index("--root") + 1]).resolve()
    list_table = "--list" in argv
    cov, excepted = coverage(list_table)
    findings = cov + lint()
    for f in findings:
        print(f)
    if findings:
        print(f"check_coverage: {len(findings)} finding(s)", file=sys.stderr)
        return 1
    print(
        "check_coverage: every public function has a vector and a property test, "
        f"except {excepted} listed in ci/coverage-exceptions.toml; lint clean"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
