from unittest import TestCase

from lapis.diagnosis import diagnose_gap
from lapis.gate import _decide_gate


class DiagnosisRoutingTests(TestCase):
    def test_unmatched_configured_source_is_insufficient_evidence(self) -> None:
        status, _ = _decide_gate(
            baseline={
                "complete_taint_path_found": False,
                "source_hit": False,
                "sink_hit": False,
                "call_context_related": False,
            },
            frontier={"available": True}, backward={"available": True},
            symbolic_present=True, local_structure={"available": True},
            negative_evidence=[], explosion_risk={"level": "low"},
            evidence={"source": {"file": "pkg/a.py", "line": 10}},
        )
        diagnosis = diagnose_gap({
            "gate_status": status,
            "decision_reason": ["source anchor was not matched"],
            "baseline_status": {},
        })

        self.assertEqual(status, "insufficient_baseline_evidence")
        self.assertEqual(diagnosis["predicted_gap_type"], "insufficient_baseline_evidence")
        self.assertEqual(diagnosis["next_step"], "repair_analysis_configuration")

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
        self.assertTrue(diagnosis["evidence_features"]["callgraph_complete_for_taint_path"])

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

    def test_global_dangling_calls_do_not_force_ccec_without_local_candidate(self) -> None:
        gate = {
            "gate_status": "candidate_fn",
            "baseline_status": {
                "source_hit": True,
                "sink_hit": True,
                "call_context_related": True,
                "complete_taint_path_found": False,
            },
            "symbolic_callee": {"present": True, "callgraph": {"dangling_edge_count": 50}},
            "local_structure_evidence": {"available": True, "kinds": [], "items": {}},
            "source_forward_frontier": {"available": True},
            "sink_backward_dependency": {"available": True},
        }

        diagnosis = diagnose_gap(gate)

        self.assertEqual(diagnosis["predicted_gap_type"], "propagation_gap")
        self.assertEqual(diagnosis["next_step"], "run_ctpc")
        self.assertTrue(diagnosis["evidence_features"]["callgraph_complete_for_taint_path"])

    def test_source_anchored_dangling_corridor_requires_ccec_before_sink_slice(self) -> None:
        gate = {
            "gate_status": "candidate_fn",
            "baseline_status": {
                "source_hit": True, "sink_hit": True,
                "call_context_related": True, "complete_taint_path_found": False,
            },
            "symbolic_callee": {"present": True, "callgraph": {"dangling_edge_count": 20}},
            "callgraph_corridor": {
                "available": True, "anchors_resolved": True, "path_exists": False,
                "source_frontier_dangling_count": 1,
            },
            "local_structure_evidence": {
                "available": True, "kinds": ["assignments"], "items": {"connectivity_candidates": []},
            },
            "source_forward_frontier": {"available": True},
            "sink_backward_dependency": {"available": True},
        }

        diagnosis = diagnose_gap(gate)

        self.assertEqual(diagnosis["predicted_gap_type"], "connectivity_gap")
        self.assertEqual(diagnosis["next_step"], "run_ccec")
        self.assertTrue(diagnosis["needs_post_ccec_rediagnosis"])

    def test_strong_connectivity_candidate_requires_ccec_before_ctpc(self) -> None:
        gate = {
            "gate_status": "candidate_fn",
            "baseline_status": {
                "source_hit": True,
                "sink_hit": True,
                "call_context_related": True,
                "complete_taint_path_found": False,
            },
            "symbolic_callee": {"present": True, "callgraph": {"dangling_edge_count": 1}},
            "local_structure_evidence": {
                "available": True,
                "kinds": ["assignments", "connectivity_candidates"],
                "items": {
                    "connectivity_candidates": [
                        {
                            "boundary_callsite": {"file": "caller.py", "line": 10},
                            "baseline_reachability": {"caller_reachable": True},
                            "suggested_materialized_edges": [{
                                "from": "caller.f",
                                "to": "callee.g",
                            }],
                        }
                    ]
                },
            },
            "source_forward_frontier": {"available": True},
            "sink_backward_dependency": {"available": True},
        }

        diagnosis = diagnose_gap(gate)

        self.assertEqual(diagnosis["predicted_gap_type"], "mixed_case")
        self.assertEqual(diagnosis["next_step"], "run_ccec_first")
        self.assertTrue(diagnosis["needs_post_ccec_rediagnosis"])
        self.assertFalse(diagnosis["evidence_features"]["callgraph_complete_for_taint_path"])

    def test_unrooted_candidate_does_not_upgrade_propagation_to_mixed(self) -> None:
        gate = {
            "gate_status": "candidate_fn",
            "baseline_status": {
                "source_hit": True, "sink_hit": True,
                "call_context_related": True, "complete_taint_path_found": False,
            },
            "symbolic_callee": {"present": True, "callgraph": {"dangling_edge_count": 1}},
            "local_structure_evidence": {
                "available": True, "kinds": ["assignments", "connectivity_candidates"],
                "items": {"connectivity_candidates": [{
                    "boundary_callsite": {"file": "other.py", "line": 9},
                    "suggested_materialized_edges": [{"to": "target.f"}],
                }]},
            },
            "source_forward_frontier": {"available": True},
            "sink_backward_dependency": {"available": True},
        }
        diagnosis = diagnose_gap(gate)
        self.assertEqual(diagnosis["predicted_gap_type"], "propagation_gap")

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
        self.assertEqual(diagnoses[0]["predicted_gap_type"], "connectivity_gap")
