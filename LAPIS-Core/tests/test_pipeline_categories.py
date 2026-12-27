import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lapis.diagnosis import diagnose_gap
from lapis.e2e import _apply_verified_ccec_dispatches, _ctpc_static_gate, _validate_closed_loop, effective_gap_type


def candidate_gate(*, source=True, sink=True, candidate=False, rooted=False, propagation=False, reported=False):
    return {
        "gate_status": "already_reported" if reported else "candidate_fn",
        "baseline_status": {
            "source_hit": source,
            "sink_hit": sink,
            "call_context_related": source and sink,
            "complete_taint_path_found": reported,
        },
        "symbolic_callee": {"present": candidate, "callgraph": {"dangling_edge_count": int(candidate)}},
        "local_structure_evidence": {
            "available": candidate or propagation,
            "kinds": (["assignments"] if propagation else []) + (["connectivity_candidates"] if candidate else []),
            "items": {
                "connectivity_candidates": [{
                    "boundary_callsite": {"file": "pkg/a.py", "line": 10},
                    "baseline_reachability": {"caller_reachable": rooted},
                    "suggested_materialized_edges": [{"target": {"file": "pkg/b.py", "line": 20}}],
                }] if candidate else [],
            },
        },
        "source_forward_frontier": {"available": source},
        "sink_backward_dependency": {"available": sink},
        "negative_evidence": [],
    }


class PipelineCategoryTests(unittest.TestCase):
    def test_exact_callsite_proof_survives_different_uast_pretty_print(self):
        edge = {
            "edge_id": "e1", "callsite": "pkg.py:2",
            "boundary_callsite": "pkg.py:2:caller:target(value)",
            "target": {"file": "pkg.py", "line": 4, "function": "target"},
        }
        evidence = {
            "local_structure_evidence": {"scoped_function_evidence": {
                "functions": [{"file": "pkg.py", "line": 4, "name": "target", "definition_identity": "pkg.target"}],
                "calls": [{"file": "pkg.py", "line": 2, "expr": "target(value)", "function": "caller"}],
            }},
            "sink_backward_slice": {},
        }
        run = {"contract_consumption": {"ccec": {
            "applicationReliable": True,
            "verifiedMaterializedEdgeCount": 1,
            "applicationObservations": {"per_edge_application": [{
                "edge_id": "e1", "application_status": "observed",
                "records": [{"callsite_check": "exact", "file": "/dataset/pkg.py",
                             "line": 2, "callsite": "target(with(value))"}],
            }]},
        }}}
        from unittest.mock import patch
        with patch("lapis.cli._build_static_dataflow_graph", return_value={"path_found": False, "path_edges": []}):
            result = _apply_verified_ccec_dispatches(
                evidence, {"candidate_edges": [edge]}, {"status": "accepted"},
                {"status": "accepted"}, run,
            )
        self.assertEqual(result["applied"][0]["edge_id"], "e1")

    def test_ctpc_static_gate_requires_proven_complete_corridor(self):
        self.assertFalse(_ctpc_static_gate({
            "predicted_gap_type": "propagation_gap",
            "evidence_features": {
                "source_hit": True, "sink_hit": True, "call_context_reachable": True,
                "callgraph_complete_for_taint_path": False,
                "source_rooted_connectivity_candidate": False,
                "path_relevant_symbolic_callee": False,
            },
        }))
        self.assertTrue(_ctpc_static_gate({
            "predicted_gap_type": "propagation_gap",
            "evidence_features": {
                "source_hit": True, "sink_hit": True,
                "callgraph_path_proven": True,
                "callgraph_complete_for_taint_path": True,
            },
        }))
        self.assertFalse(_ctpc_static_gate({
            "predicted_gap_type": "propagation_gap",
            "evidence_features": {
                "source_hit": True, "sink_hit": True, "call_context_reachable": True,
                "callgraph_path_proven": False,
                "source_rooted_connectivity_candidate": True,
            },
        }))

    def test_baseline_finding_and_proven_propagation_categories(self):
        cases = {
            "no_gap_control": candidate_gate(reported=True),
            "propagation_gap": {
                **candidate_gate(propagation=True),
                "callgraph_corridor": {
                    "available": True, "anchors_resolved": True, "path_exists": True,
                    "source_node_count": 1, "sink_node_count": 1,
                    "source_frontier_dangling_count": 0,
                },
            },
        }
        for expected, gate in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(diagnose_gap(gate)["predicted_gap_type"], expected)

    def test_effective_gap_type_records_consumed_contract_route(self):
        self.assertEqual(effective_gap_type("mixed_case", ["ccec"], "mixed_case"), "connectivity_gap")
        self.assertEqual(effective_gap_type("mixed_case", ["ccec", "ctpc"], "mixed_case"), "mixed_case")
        self.assertEqual(effective_gap_type("propagation_gap", ["ctpc"], "propagation_gap"), "propagation_gap")

    def test_contract_consumption_and_same_path_trace_are_required(self):
        with tempfile.TemporaryDirectory() as tmp, patch(
            "lapis.e2e.validate_finding_trace", return_value={"accepted": True}
        ):
            root = Path(tmp)
            scan = root / "scan"
            scan.mkdir()
            (scan / "report.sarif").write_text("{}")
            case = root / "case.json"
            case.write_text("{}")
            base = {
                "result": "finding", "returncode": 0, "report_dir": str(scan),
                "contract_consumption": {
                    "ccec": {"materializedMatched": 1, "verifiedMaterializedEdgeCount": 1,
                             "applicationReliable": True},
                    "ctpc": {"forcedFindings": 1},
                },
            }
            result = _validate_closed_loop(
                case_path=case, inference_case={}, final_run=base,
                ccec_required=True, ctpc_required=True, oracle_accessed=False, out_dir=root,
                ccec_review={"status": "accepted"}, ctpc_review={"status": "accepted"},
                runtime_path_proven=True,
            )
            missing_ctpc = _validate_closed_loop(
                case_path=case, inference_case={}, final_run={
                    **base, "contract_consumption": {
                        "ccec": {"materializedMatched": 1, "verifiedMaterializedEdgeCount": 1,
                                 "applicationReliable": True},
                        "ctpc": {"forcedFindings": 0},
                    },
                },
                ccec_required=True, ctpc_required=True, oracle_accessed=False, out_dir=root,
                ccec_review={"status": "accepted"}, ctpc_review={"status": "accepted"},
                runtime_path_proven=True,
            )

        self.assertTrue(result["accepted"])
        self.assertFalse(missing_ctpc["accepted"])
        self.assertIn("ctpc_forced_when_required", missing_ctpc["failures"])
