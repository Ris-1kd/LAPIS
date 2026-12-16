import tempfile
import unittest
from pathlib import Path

from lapis.cli import _extract_source_forward


class ForwardSliceTests(unittest.TestCase):
    def test_infers_enclosing_function_and_tracks_assignments(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sample.py").write_text(
                "def run():\n    raw = source()\n    decoded = decode(raw)\n    result = wrap(decoded)\n",
                encoding="utf-8",
            )
            result = _extract_source_forward(root, root, {"file": "sample.py", "line": 2, "symbol": "raw"})
            self.assertEqual(result["reached"], ["raw", "decoded", "result"])
            assignment_lines = [item["line"] for item in result["observations"] if item["kind"] == "assignment"]
            call_lines = [item["line"] for item in result["observations"] if item["kind"] == "call_argument_flow"]
            self.assertEqual(assignment_lines, [3, 4])
            self.assertEqual(call_lines, [3, 4])
