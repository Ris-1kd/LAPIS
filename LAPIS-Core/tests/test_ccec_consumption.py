import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.ccec import normalize_ccec_callsites, validate_ccec_candidates
from lapis.ccec_execution import actual_callsite_check, check_engine_boundary, source_call_index
from lapis.e2e import _enforce_strict_contract
from lapis.yasa_runner import summarize_contract_consumption


class CcecConsumptionTests(TestCase):
    def test_unreadable_unrelated_file_does_not_block_exact_boundary(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "pkg.py"
            source.write_text("def run(value):\n    return obj.execute(value)\n", encoding="utf-8")
            index = source_call_index(root)
            index["errors"].append({"file": "vendor/legacy.py", "error": "SyntaxError"})
            edge = {
                "boundary_callsite": "pkg.py:2:run:obj.execute(value)",
                "target": {"file": "pkg.py", "line": 1, "function": "run"},
            }
            checked = check_engine_boundary(edge, index, root)
        self.assertEqual(checked["status"], "passed")
        self.assertEqual(checked["unreadable_sources"], [])

    def test_unparseable_engine_callsite_uses_unique_source_ast(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pkg.py").write_text(
                "def entry(value):\n    obj.run(value)\n", encoding="utf-8")
            edge = {"boundary_callsite": "pkg.py:2:entry:obj.run(value)"}
            row = {"file": "pkg.py", "line": 2, "callsite": "obj.run(value:any)"}
            checked = actual_callsite_check(row, edge, root)
        self.assertEqual(checked, "exact")

    def test_normalizes_boundary_to_evidence_location(self) -> None:
        response = {
            "candidate_edges": [{
                "edge_id": "e1",
                "caller": "pkg.entry",
                "callsite": "obj.run(x)",
                "boundary_callsite": "obj.run(x)",
                "callee": "pkg.Target#line_20",
                "target": {"file": "pkg/target.py", "line": 20, "function": "run"},
            }]
        }
        evidence = {"local_structure_evidence": {"connectivity_candidates": [{
            "boundary_callsite": {"file": "pkg/entry.py", "line": 11, "function": "entry", "expr": "obj.run(x)"},
            "suggested_materialized_edges": [{"target": {"file": "pkg/target.py", "line": 20}}],
        }]}}
        normalize_ccec_callsites(response, evidence)
        self.assertEqual(response["candidate_edges"][0]["boundary_callsite"], "pkg/entry.py:11:entry:obj.run(x)")

    def test_structural_validation_rejects_abbreviated_boundary(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "pkg.py"
            source.write_text("def run():\n    return 1\n", encoding="utf-8")
            candidate = root / "candidate.json"
            candidate.write_text(json.dumps({
                "dataset_dir": str(root),
                "candidate_edges": [{
                    "edge_id": "e1", "caller": "pkg.entry", "callsite": "run()",
                    "boundary_callsite": "pkg.py:1 run()", "callee": "pkg.run#line_1",
                    "callee_kind": "real_function", "target": {"file": "pkg.py", "line": 1, "function": "run"},
                    "guards": ["g"], "guard_evidence": [{"condition": "g"}], "evidence": ["e"], "confidence": 1,
                }],
            }), encoding="utf-8")
            report = validate_ccec_candidates(candidate, root / "validation.json")
        self.assertEqual(report["status"], "rejected")
        self.assertIn("canonical_callsite", report["edge_results"][0]["missing"])

    def test_sink_reached_without_matching_contract_is_not_consumed(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lapis-ccec-diagnostics.jsonl").write_text("", encoding="utf-8")
            (root / "lapis-ccec-materialized-diagnostics.jsonl").write_text("", encoding="utf-8")
            ccec = root / "ccec.json"
            ccec.write_text(json.dumps({"candidate_edges": [{"edge_id": "e1"}]}), encoding="utf-8")
            report = summarize_contract_consumption(
                root, {"markedSourceCount": 1, "matchedSinkCount": 4, "findingCount": 0},
                ccec_file=ccec, ctpc_file=None,
            )
        self.assertEqual(report["ccec"]["status"], "provided_but_not_observed")

    def test_strict_ctpc_keeps_evidence_backed_virtual_sink(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = {
                "propagation_edges": [{
                    "edge_id": "sink-edge",
                    "pattern": {
                        "kind": "sink_argument",
                        "callee": "requests.get",
                        "argument_index": 0,
                        "virtual_final_sink": "requests.get",
                    },
                    "evidence": {
                        "file": "handlers.py",
                        "line": 252,
                        "code": "requests.get(source)",
                    },
                }]
            }
            output = _enforce_strict_contract(contract, root / "ctpc.json")
        self.assertEqual(len(output["propagation_edges"]), 1)
        self.assertEqual(output["propagation_edges"][0]["edge_id"], "sink-edge")

