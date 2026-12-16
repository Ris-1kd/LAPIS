import tempfile
import unittest
from pathlib import Path

from lapis.validator import analyze_validation_code


class CtpcValidatorPatternTests(unittest.TestCase):
    def _analyze(self, code: str):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "case.py"
            path.write_text(code, encoding="utf-8")
            return analyze_validation_code(path)

    def test_execute_fstring_with_tainted_mapping_key_is_must_flow(self):
        result = self._analyze(
            """
def source():
    return "name"
key = source()
args = {key: "value"}
query = "select 1"
Cursor().execute(query, args)
"""
        )
        self.assertEqual(result["predicted"], "finding")
        self.assertTrue(result["features"]["sink_hit"])

    def test_unrelated_guard_does_not_kill_source(self):
        result = self._analyze('''
def source():
    return "name"
key = source()
if other not in ("safe",):
    other = "safe"
args = {key: "value"}
Cursor().execute("select 1", args)
''')
        self.assertEqual(result["predicted"], "finding")
        self.assertFalse(result["features"]["kill_guard"])

    def test_whitelist_reset_is_must_kill(self):
        result = self._analyze(
            """
def source():
    return "name"
key = source()
if key not in ("name", "email"):
    key = "name"
args = {key: "value"}
Cursor().execute("select 1", args)
"""
        )
        self.assertEqual(result["predicted"], "no_finding")
        self.assertTrue(result["features"]["kill_guard"])

    def test_sanitizer_breaks_method_argument_flow(self):
        result = self._analyze(
            """
def source():
    return "payload"
value = source()
safe = sanitize(value)
Sink().execute(f"select '{safe}'")
"""
        )
        self.assertEqual(result["predicted"], "no_finding")


if __name__ == "__main__":
    unittest.main()
