from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.cli import _connectivity_candidates_from_scoped, _extract_scoped_function_evidence


class ConnectivityEvidenceTests(TestCase):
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
