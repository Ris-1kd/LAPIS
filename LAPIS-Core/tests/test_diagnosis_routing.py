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

    def test_ctpc_case_ignores_unreachable_connectivity_candidates(self) -> None:
        gate = {
            "gate_status": "candidate_fn",
            "declared_repair_branch": "ctpc",
            "baseline_status": {
                "source_hit": True,
                "sink_hit": True,
                "call_context_related": True,
                "complete_taint_path_found": False,
            },
            "symbolic_callee": {"present": False, "callgraph": {"dangling_edge_count": 0}},
            "local_structure_evidence": {
                "available": True,
                "kinds": ["assignments", "connectivity_candidates"],
                "items": {
                    "assignments": [{"target": "query"}],
                    "connectivity_candidates": [
                        {
                            "boundary_callsite": {
                                "file": "pymysql/cursors.py",
                                "line": 215,
                                "function": "_do_execute_many",
                            },
                            "baseline_reachability": {
                                "caller_reachable": False,
                                "boundary_observed": False,
                            },
                        }
                    ],
                },
            },
            "source_forward_frontier": {"available": True},
            "sink_backward_dependency": {"available": True},
        }

        diagnosis = diagnose_gap(gate)

        self.assertEqual(diagnosis["gap_type"], "propagation_gap")
        self.assertEqual(diagnosis["next_step"], "run_ctpc")

    def test_reachable_connectivity_candidate_still_routes_ccec_first(self) -> None:
        gate = {
            "gate_status": "candidate_fn",
            "baseline_status": {
                "source_hit": True,
                "sink_hit": True,
                "call_context_related": True,
                "complete_taint_path_found": False,
            },
            "symbolic_callee": {"present": False, "callgraph": {"dangling_edge_count": 0}},
            "local_structure_evidence": {
                "available": True,
                "kinds": ["assignments", "connectivity_candidates"],
                "items": {
                    "assignments": [{"target": "value"}],
                    "connectivity_candidates": [
                        {
                            "boundary_callsite": {"file": "manager.py", "line": 15},
                            "baseline_reachability": {
                                "caller_reachable": True,
                                "boundary_observed": False,
                                "boundary_resolved": False,
                            },
                        }
                    ],
                },
            },
            "source_forward_frontier": {"available": True},
            "sink_backward_dependency": {"available": True},
        }

        diagnosis = diagnose_gap(gate)

        self.assertEqual(diagnosis["gap_type"], "connectivity_gap")
        self.assertEqual(diagnosis["next_step"], "run_ccec_first")

    def test_resolved_reachable_call_does_not_route_to_ccec(self) -> None:
        gate = {
            "gate_status": "candidate_fn",
            "baseline_status": {"source_hit": True, "sink_hit": True},
            "symbolic_callee": {"present": False},
            "local_structure_evidence": {
                "available": True,
                "kinds": ["assignments", "connectivity_candidates"],
                "items": {
                    "assignments": [{"target": "query"}],
                    "connectivity_candidates": [
                        {
                            "boundary_callsite": {"file": "driver.py", "line": 10},
                            "baseline_reachability": {
                                "caller_reachable": True,
                                "boundary_observed": True,
                                "boundary_resolved": True,
                            },
                        }
                    ],
                },
            },
            "source_forward_frontier": {"available": True},
            "sink_backward_dependency": {"available": True},
        }

        diagnosis = diagnose_gap(gate)

        self.assertEqual(diagnosis["gap_type"], "propagation_gap")
        self.assertEqual(diagnosis["next_step"], "run_ctpc")
