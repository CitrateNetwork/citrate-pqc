#!/usr/bin/env python3
"""Self-test for ci/check_coverage.py (L9-WP19): the check fails, naming the function or the
line, for each thing it exists to stop. Runs on throwaway crate trees in a temp dir.

    python3 -m unittest ci/check_coverage_test.py
"""
from __future__ import annotations

import io
import pathlib
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

CHECK = pathlib.Path(__file__).resolve().parent / "check_coverage.py"
# The fixture mirrors the checker's module list, so adding a public module to the checker can never
# leave the self-test building a tree without it (R4b on citrate-pqc#22).
_LIST = re.search(r"PUBLIC_MODULES = \[([^\]]*)\]", CHECK.read_text())
MODULES = [m.strip().strip('"') for m in _LIST.group(1).split(",")] if _LIST else []
assert MODULES, "check_coverage.py must define PUBLIC_MODULES"


def tree(src: dict[str, str], tests: dict[str, str], exceptions: str = "") -> pathlib.Path:
    root = pathlib.Path(tempfile.mkdtemp(prefix="cov-"))
    (root / "src").mkdir()
    (root / "tests").mkdir()
    (root / "ci").mkdir()
    for m in MODULES:
        (root / "src" / f"{m}.rs").write_text(textwrap.dedent(src.get(m, "")))
    for name, body in tests.items():
        (root / "tests" / name).write_text(textwrap.dedent(body))
    if exceptions:
        (root / "ci" / "coverage-exceptions.toml").write_text(textwrap.dedent(exceptions))
    return root


def run(root: pathlib.Path) -> tuple[int, str]:
    p = subprocess.run([sys.executable, str(CHECK), "--root", str(root)], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


KEM = """
    pub struct SharedSecret([u8; 32]);
    impl SharedSecret {
        pub fn as_bytes(&self) -> &[u8; 32] { &self.0 }
    }
    pub fn decapsulate(x: u8) -> u8 { x }
"""
VECTOR_TEST = """
    mod common;
    use citrate_pqc::kem::{self, SharedSecret};
    #[test] fn kat() { let _ = read_vector("x"); kem::decapsulate(1); let s: SharedSecret; s.as_bytes(); }
"""
PROP_TEST = """
    use citrate_pqc::kem::{self, SharedSecret};
    proptest! { #[test] fn p(x in any::<u8>()) { kem::decapsulate(x); let s: SharedSecret; s.as_bytes(); } }
"""


class Coverage(unittest.TestCase):
    def test_every_pub_fn_has_vector_and_prop_test(self):
        code, out = run(tree({"kem": KEM}, {"kat.rs": VECTOR_TEST, "props.rs": PROP_TEST}))
        self.assertEqual(code, 0, out)

    def test_new_pub_fn_without_vector_fails_naming_it(self):
        src = KEM + "\n    pub fn encapsulate_v2(x: u8) -> u8 { x }\n"
        code, out = run(tree({"kem": src}, {"kat.rs": VECTOR_TEST, "props.rs": PROP_TEST}))
        self.assertEqual(code, 1, out)
        self.assertIn("kem::encapsulate_v2 has no vector test", out)
        self.assertIn("kem::encapsulate_v2 has no property test", out)

    def test_const_and_async_pub_fns_count_as_api(self):
        src = KEM + "\n    pub const fn len_v2() -> usize { 1 }\n    pub async fn dial_v2() {}\n"
        code, out = run(tree({"kem": src}, {"kat.rs": VECTOR_TEST, "props.rs": PROP_TEST}))
        self.assertEqual(code, 1, out)
        self.assertIn("kem::len_v2 has no vector test", out)
        self.assertIn("kem::dial_v2 has no vector test", out)

    def test_vector_without_property_fails(self):
        code, out = run(tree({"kem": KEM}, {"kat.rs": VECTOR_TEST}))
        self.assertEqual(code, 1, out)
        self.assertIn("kem::decapsulate has no property test", out)
        self.assertNotIn("has no vector test", out)

    def test_pub_crate_and_cfg_test_fns_are_not_api(self):
        src = KEM + "\n    pub(crate) fn helper() {}\n    #[cfg(test)]\n    mod t { pub fn only_tests() {} }\n"
        code, out = run(tree({"kem": src}, {"kat.rs": VECTOR_TEST, "props.rs": PROP_TEST}))
        self.assertEqual(code, 0, out)

    def test_cfg_test_item_mid_file_does_not_hide_the_rest(self):
        # Reviewer-E's probe: a one-line cfg(test) item, then new API with an L1 violation.
        for item in (
            "#[cfg(test)]\n    const _PROBE: u8 = 0;\n",
            "#[cfg(test)]\n    fn helper() -> u8 {\n        1\n    }\n",
            "#[cfg(test)]\n    mod t {\n        fn f() {}\n    }\n",
            "#[cfg(test)] fn inline_helper() -> u8 { 1 }\n",
            "#[cfg(test)]\n    #[allow(dead_code)]\n    fn two_attrs() {}\n",
        ):
            src = KEM + "\n    " + item + "    pub fn brand_new_api(key: &[u8], other: &[u8]) -> bool { key == other }\n"
            code, out = run(tree({"kem": src}, {"kat.rs": VECTOR_TEST, "props.rs": PROP_TEST}))
            self.assertEqual(code, 1, item + out)
            self.assertIn("kem::brand_new_api has no vector test", out, item)
            self.assertIn("L1", out, item)

    def test_braces_in_literals_inside_a_cfg_test_item_do_not_hide_the_rest(self):
        # Reviewer-H's probe @5feffa2: a brace inside a string or char literal of a skipped
        # cfg(test) item must not keep the skip running (or end it) past the item.
        for item in (
            '#[cfg(test)]\n    const _S: &str = "{";\n',
            '#[cfg(test)]\n    const _S: &str = "}";\n',
            '#[cfg(test)]\n    const _J: &str = "{\\"a\\":";\n',
            '#[cfg(test)]\n    const _R: &str = r#"{ "a": "#;\n',
            '#[cfg(test)]\n    const _M: &str = "line one {\n    line two";\n',
            "#[cfg(test)]\n    const _C: char = '{';\n",
            "#[cfg(test)]\n    const _B: u8 = b'{';\n",
            '#[cfg(test)]\n    fn helper() -> &\'static str {\n        "{"\n    }\n',
            '#[cfg(test)]\n    fn helper<\'a>(x: &\'a str) -> &\'a str {\n        x /* { */\n    }\n',
            '#[cfg(test)]\n    mod t {\n        const J: &str = "}}}";\n        fn f() {}\n    }\n',
        ):
            src = KEM + "\n    " + item + "    pub fn brand_new_api(key: &[u8], other: &[u8]) -> bool { key == other }\n"
            code, out = run(tree({"kem": src}, {"kat.rs": VECTOR_TEST, "props.rs": PROP_TEST}))
            self.assertEqual(code, 1, item + out)
            self.assertIn("kem::brand_new_api has no vector test", out, item)
            self.assertIn("L1", out, item)

    def test_pub_fn_text_inside_a_string_is_not_api(self):
        src = KEM + '\n    const DOC: &str = "\n    pub fn not_api() {}\n    ";\n'
        code, out = run(tree({"kem": src}, {"kat.rs": VECTOR_TEST, "props.rs": PROP_TEST}))
        self.assertEqual(code, 0, out)

    def test_pub_mod_missing_from_the_list_fails(self):
        root = tree({"kem": KEM}, {"kat.rs": VECTOR_TEST, "props.rs": PROP_TEST})
        (root / "src" / "lib.rs").write_text("pub mod kem;\npub mod brand_new;\n#[cfg(feature = \"hazmat\")]\npub mod hazmat;\n")
        code, out = run(root)
        self.assertEqual(code, 1, out)
        self.assertIn("pub mod brand_new is public API but not in PUBLIC_MODULES", out)
        self.assertNotIn("hazmat", out)

    def test_exception_with_reason_passes_and_stale_exception_fails(self):
        exc = """
            [[exception]]
            fn = "kem::decapsulate"
            kind = "property"
            reason = "a reason that is long enough to read"
        """
        code, out = run(tree({"kem": KEM}, {"kat.rs": VECTOR_TEST}, exc))
        self.assertEqual(code, 1, out)  # SharedSecret::as_bytes still has no property test
        self.assertNotIn("kem::decapsulate has no property test", out)
        code, out = run(tree({"kem": KEM}, {"kat.rs": VECTOR_TEST, "props.rs": PROP_TEST}, exc))
        self.assertEqual(code, 1, out)
        self.assertIn("stale exception kem::decapsulate (property)", out)

    def test_exception_needs_a_reason(self):
        exc = '[[exception]]\nfn = "kem::decapsulate"\nkind = "property"\nreason = "later"\n'
        code, out = run(tree({"kem": KEM}, {"kat.rs": VECTOR_TEST}, exc))
        self.assertNotEqual(code, 0)
        self.assertIn("bad row", out)


class Lint(unittest.TestCase):
    def lint_out(self, body: str) -> tuple[int, str]:
        src = KEM + textwrap.dedent(body)
        return run(tree({"kem": src}, {"kat.rs": VECTOR_TEST, "props.rs": PROP_TEST}))

    def test_l1_eq_on_secret_named_value(self):
        code, out = self.lint_out("\n    fn f(tag: &[u8], other: &[u8]) -> bool { tag == other }\n")
        self.assertEqual(code, 1, out)
        self.assertIn("L1", out)

    def test_l1_allows_lengths_constants_and_enums(self):
        body = """
            fn f(tag: &[u8], counter: u32) -> bool {
                tag.len() == 16 && counter == REKEY_INTERVAL && key_kind == Kind::A
            }
        """
        code, out = self.lint_out(body)
        self.assertEqual(code, 0, out)

    def test_l2_derive_debug_on_secret_type(self):
        code, out = self.lint_out("\n    #[derive(Clone, Debug)]\n    pub struct HybridSecretKey([u8; 32]);\n")
        self.assertEqual(code, 1, out)
        self.assertIn("L2 #[derive(Debug)] on HybridSecretKey", out)
        code, out = self.lint_out("\n    #[derive(Clone, Debug)]\n    pub struct PublicKeyBytes([u8; 32]);\n")
        self.assertEqual(code, 0, out)

    def test_l3_gcm_siv_and_blake3_derive_key(self):
        for body in ("\n    use aes_gcm_siv::Aes256GcmSiv;\n", "\n    fn k() { blake3::derive_key(\"c\", b\"k\"); }\n"):
            code, out = self.lint_out(body)
            self.assertEqual(code, 1, out)
            self.assertIn("L3", out)

    def test_lint_ignores_comments_and_test_modules(self):
        body = """
            // aes_gcm_siv was the old choice; tag == other in a comment is fine
            #[cfg(test)]
            mod tests { fn f(tag: &[u8], o: &[u8]) -> bool { tag == o } }
        """
        code, out = self.lint_out(body)
        self.assertEqual(code, 0, out)


if __name__ == "__main__":
    unittest.main()
