from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.cli import _connectivity_candidates_from_scoped, _extract_scoped_function_evidence, _with_observed_line


class ConnectivityEvidenceTests(TestCase):
    def test_skips_non_utf8_python_fixture_during_blind_scan(self) -> None:
        with TemporaryDirectory() as tmp:
            dataset = Path(tmp) / "dataset"
            dataset.mkdir()
            (dataset / "usable.py").write_text("def usable():\n    return 1\n", encoding="utf-8")
            (dataset / "nonascii.py").write_bytes(b"# coding: latin-1\nvalue = '\xb1'\n")

            scoped = _extract_scoped_function_evidence(
                Path(tmp), dataset, {"analysis_scope": {}}
            )

        self.assertIn("usable", {item["name"] for item in scoped["functions"]})

    def test_sink_anchor_matches_callee_in_concrete_expression(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "code.py"
            source.write_text("return pickle.loads(syncreq(self, 1, -1))\n", encoding="utf-8")
            result = _with_observed_line(root, root, {
                "file": "code.py", "line": 1, "callee": "pickle.loads", "expr": "pickle.loads(syncreq(...))"
            })

        self.assertTrue(result["matches_anchor"])
        self.assertEqual(result["anchor_match_basis"], "callee_in_observed_line")

    def test_discovers_qualified_functions_in_intermediate_files(self) -> None:
        with TemporaryDirectory() as tmp:
            dataset = Path(tmp) / "dataset"
            dataset.mkdir()
            (dataset / "poc.py").write_text(
                "class Manager:\n    pass\n\n"
                "def driver(value):\n    manager = Manager()\n    return manager.request(value)\n",
                encoding="utf-8",
            )
            (dataset / "pool.py").write_text(
                "class Pool:\n"
                "    def urlopen(self, value):\n"
                "        return conn.request(value)\n",
                encoding="utf-8",
            )
            (dataset / "connection.py").write_text(
                "class Connection:\n"
                "    def request(self, value):\n"
                "        return super(Connection, self).request(value)\n",
                encoding="utf-8",
            )
            case = {
                "analysis_scope": {
                    "source_files": ["poc.py"],
                    "sink_files": ["connection.py"],
                    "functions_of_interest": ["driver", "Pool.urlopen", "Connection.request"],
                }
            }

            scoped = _extract_scoped_function_evidence(Path(tmp), dataset, case)
            candidates = _connectivity_candidates_from_scoped(scoped, {"callee": "super.request"})

        self.assertIn("urlopen", {item["name"] for item in scoped["functions"]})
        self.assertTrue(candidates)
        self.assertNotIn("manager.request", {item["boundary_callsite"]["callee_symbol"] for item in candidates})
        conn_candidate = next(
            item for item in candidates if item["boundary_callsite"]["callee_symbol"] == "conn.request"
        )
        self.assertEqual(conn_candidate["sink_reaching_definitions"][0]["file"], "connection.py")
