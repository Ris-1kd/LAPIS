from unittest import TestCase

from lapis.diagnosis import diagnose_gap
from lapis.gate import _decide_gate


class DiagnosisRoutingTests(TestCase):
    def test_verified_unmarked_anchors_are_instrumentation_incomplete(self) -> None:
        status, _ = _decide_gate(
            baseline={
                "complete_taint_path_found": False,
                "source_hit": False,
                "sink_hit": False,
                "call_context_related": False,
            },
            frontier={"available": False},
            backward={"available": False},
            symbolic_present=False,
            local_structure={"available": False},
            negative_evidence=[],
            explosion_risk={"level": "low"},
            evidence={"source": {"matches_anchor": True}, "sink": {"matches_anchor": True}},
        )

        diagnosis = diagnose_gap({"gate_status": status, "baseline_status": {}})
        self.assertEqual(status, "instrumentation_incomplete")
        self.assertEqual(diagnosis["predicted_gap_type"], "insufficient_baseline_evidence")
        self.assertEqual(diagnosis["next_step"], "repair_instrumentation")

    def test_gate_uses_verified_anchors_without_declared_branch(self) -> None:
        status, reasons = _decide_gate(
            baseline={
                "complete_taint_path_found": False,
                "source_hit": True,
                "sink_hit": False,
                "call_context_related": False,
            },
            frontier={"available": True},
            backward={"available": True},
            symbolic_present=False,
            local_structure={"available": False},
            negative_evidence=[],
            explosion_risk={"level": "low"},
            evidence={
                "source": {"matches_anchor": True},
                "sink": {"matches_anchor": True},
            },
        )

        self.assertEqual(status, "candidate_fn")
        self.assertFalse(any("declared" in reason for reason in reasons))

    def test_ctpc_case_ignores_unrelated_global_dangling_edges(self) -> None:
        gate = {
            "gate_status": "candidate_fn",
            "declared_repair_branch": "ctpc",
            "baseline_status": {
                "source_hit": True,
                "sink_hit": True,
                "call_context_related": True,
                "complete_taint_path_found": False,
            },
            "symbolic_callee": {"present": True, "callgraph": {"dangling_edge_count": 100}},
            "local_structure_evidence": {
                "available": True,
                "kinds": ["assignments"],
                "items": {"connectivity_candidates": []},
            },
            "source_forward_frontier": {"available": True},
            "sink_backward_dependency": {"available": True},
        }

        diagnosis = diagnose_gap(gate)

        self.assertEqual(diagnosis["predicted_gap_type"], "propagation_gap")
        self.assertEqual(diagnosis["classification_source"], "baseline_and_static_evidence_only")
        self.assertGreaterEqual(diagnosis["evidence_scores"]["propagation"], 3)
        self.assertEqual(diagnosis["next_step"], "run_ctpc")

    def test_unmatched_sink_without_scoped_edge_is_not_ccec(self) -> None:
        gate = {
            "gate_status": "candidate_fn",
            "baseline_status": {
                "source_hit": True,
                "sink_hit": False,
                "call_context_related": False,
                "complete_taint_path_found": False,
            },
            "symbolic_callee": {"present": True, "callgraph": {"dangling_edge_count": 500}},
            "local_structure_evidence": {"available": False, "kinds": [], "items": {"connectivity_candidates": []}},
            "source_forward_frontier": {"available": True},
            "sink_backward_dependency": {"available": True},
        }
        diagnosis = diagnose_gap(gate)
        self.assertEqual(diagnosis["predicted_gap_type"], "insufficient_baseline_evidence")
        self.assertEqual(diagnosis["next_step"], "repair_instrumentation")

    def test_sink_hit_ignores_weak_local_connectivity_candidate(self) -> None:
        gate = {
            "gate_status": "candidate_fn",
            "baseline_status": {
                "source_hit": True,
                "sink_hit": True,
                "complete_taint_path_found": False,
            },
            "symbolic_callee": {"present": False, "callgraph": {"dangling_edge_count": 0}},
            "local_structure_evidence": {
                "available": True,
                "kinds": ["assignments", "dict_literals", "connectivity_candidates"],
                "items": {"connectivity_candidates": [{"callee": "weak-candidate"}]},
            },
            "source_forward_frontier": {"available": True},
            "sink_backward_dependency": {"available": True},
        }

        diagnosis = diagnose_gap(gate)

        self.assertEqual(diagnosis["predicted_gap_type"], "propagation_gap")
        self.assertEqual(diagnosis["evidence_scores"], {"connectivity": 0, "propagation": 7})

    def test_declared_repair_branch_cannot_change_diagnosis(self) -> None:
        common = {
            "gate_status": "candidate_fn",
            "baseline_status": {
                "source_hit": True,
                "sink_hit": False,
                "call_context_related": False,
                "complete_taint_path_found": False,
            },
            "symbolic_callee": {"present": True, "callgraph": {"dangling_edge_count": 1}},
            "local_structure_evidence": {"available": False, "kinds": [], "items": {}},
            "source_forward_frontier": {"available": True},
            "sink_backward_dependency": {"available": True},
        }

        diagnoses = []
        for label in (None, "ctpc", "ccec", "ccec_then_ctpc", "no_repair"):
            gate = {**common, "declared_repair_branch": label}
            diagnoses.append(diagnose_gap(gate))

        self.assertTrue(all(item == diagnoses[0] for item in diagnoses[1:]))
        self.assertEqual(diagnoses[0]["predicted_gap_type"], "insufficient_baseline_evidence")
