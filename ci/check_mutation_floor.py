#!/usr/bin/env python3
"""L9-WP19 assurance ratchet, part 3: mutation score floor for citrate-pqc.

    python3 ci/check_mutation_floor.py mutants.out/outcomes.json   # check against the floor
    python3 ci/check_mutation_floor.py --root DIR OUTCOMES          # floor file of another tree
    python3 ci/check_mutation_floor.py --ratchet BASE.toml HEAD.toml # PR time: floors never fall

Reads the outcomes.json that cargo-mutants (27.x) writes and scores three groups:
- envelope       every mutant in src/envelope.rs (CPE-1)
- sym            every mutant in src/sym.rs (CPS-1)
- verify_dual    mutants inside sig::verify_dual (src/sig.rs)

score = caught / (caught + missed + timeout), in percent, one decimal. A timeout counts as
not caught (a mutant the tests could not finish on is not shown to be killed). Unviable mutants
(that do not build) are left out.

ci/mutation-floor.toml holds one floor per group. It only rises. A run below a floor fails; a run
1 point or more above it is reported (in the job's step summary) so the next PR raises the floor.
`--ratchet` (the PR-time assurance job) compares the file at the PR base with the head: a lowered
floor, a removed group or a deleted file fails (an empty BASE file means the base had none). With no
floor file yet (the first run), the scores are printed with the TOML to record, and the check
passes. A group with no mutants at all fails: a filter or a refactor that drops a group must not
pass as a perfect score.
"""
from __future__ import annotations

import json
import pathlib
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
GROUPS = ("envelope", "sym", "verify_dual")


def group_of(mutant: dict) -> str | None:
    file = mutant.get("file") or ""
    fn = (mutant.get("function") or {}).get("function_name") or ""
    if file == "src/envelope.rs":
        return "envelope"
    if file == "src/sym.rs":
        return "sym"
    if file == "src/sig.rs" and (fn == "verify_dual" or fn.endswith("::verify_dual")):
        return "verify_dual"
    return None


def tally(outcomes: dict) -> dict[str, dict[str, int]]:
    counts = {g: {"caught": 0, "missed": 0, "timeout": 0, "unviable": 0} for g in GROUPS}
    for o in outcomes.get("outcomes", []):
        scenario = o.get("scenario")
        if not isinstance(scenario, dict) or "Mutant" not in scenario:
            continue  # the baseline
        g = group_of(scenario["Mutant"])
        if g is None:
            continue
        key = {
            "CaughtMutant": "caught",
            "MissedMutant": "missed",
            "Timeout": "timeout",
            "Unviable": "unviable",
        }.get(o.get("summary"))
        if key is None:
            raise SystemExit(f"unexpected outcome summary {o.get('summary')!r} for {scenario['Mutant'].get('name')}")
        counts[g][key] += 1
    return counts


def score(c: dict[str, int]) -> float | None:
    n = c["caught"] + c["missed"] + c["timeout"]
    return None if n == 0 else round(100.0 * c["caught"] / n, 1)


def floors(path: pathlib.Path) -> dict[str, float] | None:
    """The [floor] table of a floor file, or None when the file is absent or empty."""
    if not path.exists() or not path.read_text().strip():
        return None
    return {k: float(v) for k, v in tomllib.loads(path.read_text()).get("floor", {}).items()}


def ratchet(base_path: pathlib.Path, head_path: pathlib.Path) -> int:
    base, head = floors(base_path), floors(head_path)
    findings: list[str] = []
    if base is not None and head is None:
        findings.append("ci/mutation-floor.toml was deleted; floors only rise")
    elif base is not None and head is not None:
        for g, v in sorted(base.items()):
            if g not in head:
                findings.append(f"{g}: floor row removed (was {v})")
            elif head[g] < v:
                findings.append(f"{g}: floor lowered from {v} to {head[g]}")
    for f in findings:
        print(f)
    if not findings:
        print("mutation floor: no group lowered or removed")
    return 1 if findings else 0


def main(argv: list[str]) -> int:
    if argv[:1] == ["--ratchet"] and len(argv) == 3:
        return ratchet(pathlib.Path(argv[1]), pathlib.Path(argv[2]))
    root = ROOT
    if "--root" in argv:
        i = argv.index("--root")
        root = pathlib.Path(argv[i + 1]).resolve()
        argv = argv[:i] + argv[i + 2 :]
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    outcomes = json.loads(pathlib.Path(argv[0]).read_text())
    counts = tally(outcomes)
    scores = {g: score(c) for g, c in counts.items()}
    for g in GROUPS:
        c = counts[g]
        print(f"{g:12} score={scores[g]}  caught={c['caught']} missed={c['missed']} timeout={c['timeout']} unviable={c['unviable']}")
    findings = [f"{g}: no mutants scored (filter or refactor dropped the group)" for g in GROUPS if scores[g] is None]
    floor_path = root / "ci" / "mutation-floor.toml"
    if not floor_path.exists():
        print("no ci/mutation-floor.toml yet: record this run's scores as the floor:")
        print("[floor]")
        for g in GROUPS:
            if scores[g] is not None:
                print(f"{g} = {scores[g]}")
    else:
        floor = tomllib.loads(floor_path.read_text()).get("floor", {})
        for g in GROUPS:
            if g not in floor:
                findings.append(f"{g}: no floor in ci/mutation-floor.toml")
                continue
            if scores[g] is None:
                continue
            if scores[g] < float(floor[g]):
                findings.append(f"{g}: mutation score {scores[g]} is below the floor {floor[g]}")
            elif scores[g] >= float(floor[g]) + 1.0:
                print(f"{g}: score {scores[g]} is above the floor {floor[g]}: raise the floor")
    for f in findings:
        print(f)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
