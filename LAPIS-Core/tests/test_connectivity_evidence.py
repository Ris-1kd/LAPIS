from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import json

from lapis.cli import (
    _annotate_connectivity_reachability,
    _connectivity_candidates_from_scoped,
    _extract_scoped_function_evidence,
)


class ConnectivityEvidenceTests(TestCase):
    def test_reachable_unresolved_boundary_ranks_before_orphan_chain(self) -> None:
        with TemporaryDirectory() as tmp:
            callgraph_path = Path(tmp) / "callgraph.json"
            entry_id = "entry [driver.py : 1_2]"
            caller_id = "dispatch [manager.py : 10_20]"
            downstream_id = "downstream [target.py : 30_40]"
            callgraph_path.write_text(json.dumps({
                "nodes": {
                    entry_id: {
                        "id": entry_id,
                        "funcDef": {"name": "entry", "loc": {"sourcefile": "/repo/driver.py"}},
                    },
                    caller_id: {
                        "id": caller_id,
                        "funcDef": {"name": "dispatch", "loc": {"sourcefile": "/repo/manager.py"}},
                    },
                    downstream_id: {
                        "id": downstream_id,
                        "funcDef": {"name": "downstream", "loc": {"sourcefile": "/repo/target.py"}},
                    },
                },
                "edges": {
                    "entry->dispatch": {
                        "sourceNodeId": entry_id,
                        "targetNodeId": caller_id,
                        "callSite": {"loc": {"sourcefile": "/repo/driver.py", "start": {"line": 2}}},
                    },
                    "dispatch->symbolic": {
                        "sourceNodeId": caller_id,
                        "targetNodeId": "symbolic.run",
                        "callSite": {"loc": {"sourcefile": "/repo/manager.py", "start": {"line": 15}}},
                    },
                },
            }), encoding="utf-8")
            orphan = {
                "boundary_callsite": {"file": "target.py", "line": 35, "function": "downstream"},
                "sink_reaching_definitions": [{"sink_path": ["sink(value)"]}],
            }
            frontier = {
                "boundary_callsite": {"file": "manager.py", "line": 15, "function": "dispatch"},
                "sink_reaching_definitions": [{"sink_path": ["next(value)", "sink(value)"]}],
            }
            ranked = _annotate_connectivity_reachability(
                [orphan, frontier],
                callgraph_path,
                {"source": {"file": "driver.py", "function": "entry"}},
            )

        self.assertEqual(ranked[0]["boundary_callsite"], frontier["boundary_callsite"])
        self.assertTrue(ranked[0]["baseline_reachability"]["boundary_observed"])
        self.assertFalse(ranked[1]["baseline_reachability"]["caller_reachable"])

    def test_subscript_receiver_sink_and_transitive_method_are_retained(self) -> None:
        scoped = {
            "functions": [
                {"name": "entry", "file": "a.py", "line": 1},
                {"name": "dispatch", "file": "b.py", "line": 10},
                {"name": "run", "file": "b.py", "line": 20},
            ],
            "calls": [
                {"function": "entry", "function_line": 1, "file": "a.py", "line": 2,
                 "callee": "backend.dispatch", "expr": "backend.dispatch(value)"},
                {"function": "dispatch", "function_line": 10, "file": "b.py", "line": 11,
                 "callee": "run", "expr": "run(value)"},
                {"function": "run", "function_line": 20, "file": "b.py", "line": 21,
                 "callee": "execute", "expr": "context['connection'].execute(value)"},
            ],
            "assignments": [],
            "imports": {},
        }
        candidates = _connectivity_candidates_from_scoped(
            scoped, {"callee": "context['connection'].execute"}
        )
        boundary = next(item for item in candidates if item["boundary_callsite"]["callee_symbol"] == "backend.dispatch")
        self.assertEqual(boundary["sink_reaching_definitions"][0]["name"], "dispatch")

    def test_explicit_standard_library_receiver_is_not_rebound(self) -> None:
        scoped = {
            "functions": [{"name": "load", "file": "handlers.py", "line": 10}],
            "calls": [
                {"function": "driver", "function_line": 1, "file": "driver.py", "line": 2,
                 "callee": "json.load", "expr": "json.load(stream)"},
                {"function": "load", "function_line": 10, "file": "handlers.py", "line": 11,
                 "callee": "open", "expr": "open(path)"},
            ],
            "assignments": [],
            "imports": {"json": "json"},
        }
        self.assertEqual(_connectivity_candidates_from_scoped(scoped, {"callee": "open"}), [])

    def test_scoped_extraction_expands_locally_called_methods(self) -> None:
        with TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "case.py").write_text(
                "class Client:\n"
                "    def export(self, value):\n"
                "        return self.run(value)\n"
                "    def run(self, value):\n"
                "        return sink(value)\n"
                "def entry(client: Client, value, extras):\n"
                "    return client.export(value, option=True, **extras)\n",
                encoding="utf-8",
            )
            scoped = _extract_scoped_function_evidence(dataset, dataset, {
                "analysis_scope": {
                    "source_files": ["case.py"],
                    "sink_files": ["case.py"],
                    "functions_of_interest": ["entry", "run"],
                }
            })
        functions = {item["name"]: item for item in scoped["functions"]}
        self.assertIn("export", functions)
        self.assertEqual(functions["entry"]["parameter_annotations"]["client"], "Client")
        self.assertEqual(functions["export"]["owner_class"], "Client")
        entry_call = next(item for item in scoped["calls"] if item["function"] == "entry")
        self.assertEqual(entry_call["argument_count"], 3)
        self.assertEqual(entry_call["args"], ["value", "option=True", "**extras"])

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
        self.assertEqual(conn_candidate["observed_guard_facts"]["receiver_member"], "conn")
        self.assertEqual(conn_candidate["observed_guard_facts"]["callee_member"], "request")
