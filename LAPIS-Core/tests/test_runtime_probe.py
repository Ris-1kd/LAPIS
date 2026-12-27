from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

from lapis.path_compat import ast_unparse
from lapis.runtime_probe import run_python_runtime_probe


class RuntimeProbeTests(unittest.TestCase):
    def test_fstring_sink_argument_tracks_embedded_source_value(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "probe.py"
            source.write_text(
                "def source():\n"
                "    return \"probe-token-123456\"\n"
                "\n"
                "class Cursor:\n"
                "    def execute(self, query):\n"
                "        return query\n"
                "\n"
                "def driver():\n"
                "    value = source()\n"
                "    cursor = Cursor()\n"
                "    return cursor.execute(f\"SELECT '{value}'\")\n",
                encoding="utf-8",
            )
            call = ast.parse(source.read_text(encoding="utf-8")).body[-1].body[-1].value
            report = run_python_runtime_probe(
                dataset_dir=root,
                source={"file": "probe.py", "line": 9, "symbol": "value"},
                sink={
                    "file": "probe.py", "line": 11, "callee": "cursor.execute",
                    "argument": "SQL f-string", "expression": ast_unparse(call.args[0]),
                },
                entrypoint="driver",
                out_path=root / "runtime_probe.json",
            )
        self.assertTrue(report["accepted"], report)
        self.assertTrue(report["sink"]["source_value_contained_at_argument"])
        self.assertEqual(report["sink"]["argument"], "SQL f-string")


if __name__ == "__main__":
    unittest.main()
