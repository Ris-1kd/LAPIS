from unittest import TestCase

from lapis.diagnosis import diagnose_gap


class DiagnosisRoutingTests(TestCase):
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

        self.assertEqual(diagnosis["gap_type"], "propagation_gap")
        self.assertEqual(diagnosis["next_step"], "run_ctpc")
