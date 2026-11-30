#!/usr/bin/env python3
"""Self-test for ci/check_mutation_floor.py (L9-WP19 part 3). The fixtures follow the
outcomes.json shape of cargo-mutants 27.1.0 (LabOutcome / ScenarioOutcome / Mutant serializers):
`scenario` is "Baseline" or {"Mutant": {name, package, file, function: {function_name, ...}, ...}}
and `summary` is CaughtMutant | MissedMutant | Timeout | Unviable | Success.

    python3 -m unittest ci/check_mutation_floor_test.py
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

CHECK = pathlib.Path(__file__).resolve().parent / "check_mutation_floor.py"


def mutant(file: str, fn: str | None, summary: str, n: int = 0) -> dict:
    return {
        "scenario": {
            "Mutant": {
                "name": f"{file}:{n}:1: replace {fn or '?'} with Default::default()",
                "package": "citrate-pqc",
                "file": file,
                "function": None if fn is None else {"function_name": fn, "return_type": "", "span": {}},
                "span": {},
                "replacement": "Default::default()",
                "genre": "FnValue",
            }
        },
        "summary": summary,
        "log_path": "log/x.log",
        "diff_path": None,
        "phase_results": [],
    }


def run(outcomes: list[dict], floor: str | None) -> tuple[int, str]:
    root = pathlib.Path(tempfile.mkdtemp(prefix="mut-"))
    (root / "ci").mkdir()
    if floor is not None:
        (root / "ci" / "mutation-floor.toml").write_text(floor)
    path = root / "outcomes.json"
    path.write_text(json.dumps({"outcomes": [{"scenario": "Baseline", "summary": "Success"}] + outcomes}))
    p = subprocess.run([sys.executable, str(CHECK), "--root", str(root), str(path)], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


ALL_CAUGHT = [
    mutant("src/envelope.rs", "seal", "CaughtMutant", 1),
    mutant("src/sym.rs", "seal_value", "CaughtMutant", 2),
    mutant("src/sig.rs", "verify_dual", "CaughtMutant", 3),
]
FLOOR = "[floor]\nenvelope = 80.0\nsym = 80.0\nverify_dual = 80.0\n"


class MutationFloor(unittest.TestCase):
    def test_first_run_without_a_floor_prints_it_and_passes(self):
        code, out = run(ALL_CAUGHT, None)
        self.assertEqual(code, 0, out)
        self.assertIn("record this run's scores", out)
        self.assertIn("verify_dual = 100.0", out)

    def test_at_or_above_the_floor_passes(self):
        code, out = run(ALL_CAUGHT, FLOOR)
        self.assertEqual(code, 0, out)
        self.assertIn("raise the floor", out)

    def test_below_the_floor_fails_naming_the_group(self):
        missed = ALL_CAUGHT + [mutant("src/sym.rs", "open_value", "MissedMutant", 4)]
        code, out = run(missed, FLOOR)  # sym = 1/2 = 50.0
        self.assertEqual(code, 1, out)
        self.assertIn("sym: mutation score 50.0 is below the floor 80.0", out)

    def test_a_timeout_is_not_caught_and_unviable_is_left_out(self):
        rows = ALL_CAUGHT + [
            mutant("src/envelope.rs", "open", "Timeout", 5),
            mutant("src/envelope.rs", "open", "Unviable", 6),
        ]
        code, out = run(rows, FLOOR)  # envelope = 1/2 = 50.0
        self.assertEqual(code, 1, out)
        self.assertIn("envelope: mutation score 50.0", out)
        self.assertIn("unviable=1", out)

    def test_only_verify_dual_counts_in_sig_and_other_files_are_ignored(self):
        rows = ALL_CAUGHT + [
            mutant("src/sig.rs", "classical_message", "MissedMutant", 7),
            mutant("src/kem.rs", "decapsulate", "MissedMutant", 8),
            mutant("src/sig.rs", None, "MissedMutant", 9),
        ]
        code, out = run(rows, FLOOR)
        self.assertEqual(code, 0, out)

    def test_a_group_with_no_mutants_fails(self):
        code, out = run(ALL_CAUGHT[:2], FLOOR)
        self.assertEqual(code, 1, out)
        self.assertIn("verify_dual: no mutants scored", out)
        code, out = run(ALL_CAUGHT[:2], None)
        self.assertEqual(code, 1, out)

    def test_a_missing_floor_row_fails(self):
        code, out = run(ALL_CAUGHT, "[floor]\nenvelope = 80.0\nsym = 80.0\n")
        self.assertEqual(code, 1, out)
        self.assertIn("verify_dual: no floor", out)

    def test_an_unknown_summary_is_refused(self):
        code, out = run(ALL_CAUGHT + [mutant("src/sym.rs", "x", "Exploded", 10)], FLOOR)
        self.assertNotEqual(code, 0, out)
        self.assertIn("unexpected outcome summary", out)


def ratchet(base: str | None, head: str | None) -> tuple[int, str]:
    root = pathlib.Path(tempfile.mkdtemp(prefix="mutr-"))
    b = root / "base.toml"
    h = root / "head.toml"
    b.write_text(base or "")  # an empty base file = the base has no floor file
    if head is not None:
        h.write_text(head)
    p = subprocess.run([sys.executable, str(CHECK), "--ratchet", str(b), str(h)], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


class FloorOnlyRises(unittest.TestCase):
    # Reviewer R4 on #20: the PR-time job compares the floor file at the PR base and at head.
    def test_a_lowered_floor_fails(self):
        code, out = ratchet(FLOOR, FLOOR.replace("sym = 80.0", "sym = 60.0"))
        self.assertEqual(code, 1, out)
        self.assertIn("sym: floor lowered from 80.0 to 60.0", out)

    def test_a_removed_group_fails(self):
        code, out = ratchet(FLOOR, "[floor]\nenvelope = 80.0\nsym = 80.0\n")
        self.assertEqual(code, 1, out)
        self.assertIn("verify_dual: floor row removed", out)

    def test_a_deleted_floor_file_fails(self):
        code, out = ratchet(FLOOR, None)
        self.assertEqual(code, 1, out)
        self.assertIn("deleted", out)

    def test_raised_or_unchanged_floors_and_a_first_floor_pass(self):
        self.assertEqual(ratchet(FLOOR, FLOOR)[0], 0)
        self.assertEqual(ratchet(FLOOR, FLOOR.replace("sym = 80.0", "sym = 85.5"))[0], 0)
        self.assertEqual(ratchet(None, FLOOR)[0], 0)
        self.assertEqual(ratchet(None, None)[0], 0)


if __name__ == "__main__":
    unittest.main()
