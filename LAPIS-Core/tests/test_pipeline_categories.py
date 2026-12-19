import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lapis.diagnosis import diagnose_gap
from lapis.e2e import _validate_closed_loop, effective_gap_type


def candidate_gate(*, source=True, sink=True, candidate=False, propagation=False, reported=False):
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
                    "suggested_materialized_edges": [{"target": {"file": "pkg/b.py", "line": 20}}],
                }] if candidate else [],
            },
        },
        "source_forward_frontier": {"available": source},
        "sink_backward_dependency": {"available": sink},
        "negative_evidence": [],
    }


class PipelineCategoryTests(unittest.TestCase):
    def test_four_category_diagnosis(self):
        cases = {
            "no_gap_control": candidate_gate(reported=True),
            "connectivity_gap": candidate_gate(candidate=True),
            "propagation_gap": candidate_gate(propagation=True),
            "mixed_case": candidate_gate(candidate=True, propagation=True),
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
                "result": "finding", "report_dir": str(scan),
                "contract_consumption": {
                    "ccec": {"materializedMatched": 1},
                    "ctpc": {"forcedFindings": 1},
                },
            }
            result = _validate_closed_loop(
                case_path=case, inference_case={}, final_run=base,
                ccec_required=True, ctpc_required=True, oracle_accessed=False, out_dir=root,
                ccec_review={"status": "accepted"}, ctpc_review={"status": "accepted"},
            )
            missing_ctpc = _validate_closed_loop(
                case_path=case, inference_case={}, final_run={
                    **base, "contract_consumption": {"ccec": {"materializedMatched": 1}, "ctpc": {"forcedFindings": 0}},
                },
                ccec_required=True, ctpc_required=True, oracle_accessed=False, out_dir=root,
                ccec_review={"status": "accepted"}, ctpc_review={"status": "accepted"},
            )

        self.assertTrue(result["accepted"])
        self.assertFalse(missing_ctpc["accepted"])
        self.assertIn("ctpc_forced_when_required", missing_ctpc["failures"])
