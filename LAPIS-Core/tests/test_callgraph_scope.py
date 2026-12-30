import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from lapis.cli import _discover_callgraph_scope


class CallgraphScopeTests(unittest.TestCase):
    def test_top_level_function_scope_walk_terminates_and_keeps_anchor(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.py").write_text(
                "def cve_trigger():\n"
                "    value = source()\n"
                "    sink(value)\n",
                encoding="utf-8",
            )
            case = {
                "analysis_scope": {"manifest_entrypoint": "cve_trigger"},
                "source": {"file": "case.py", "line": 2, "symbol": "value"},
                "sink": {"file": "case.py", "line": 3, "symbol": "value"},
            }
            names, files = _discover_callgraph_scope(root, root, case, ["case.py"])
        self.assertIn("cve_trigger", names)
        self.assertIn("case.py", files)
