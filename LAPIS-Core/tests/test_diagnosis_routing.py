import json
import tempfile
from pathlib import Path
from unittest import TestCase

from lapis.diagnosis import build_gap_diagnosis_report, diagnose_gap
from lapis.e2e import _ctpc_static_gate
from lapis.gate import _decide_gate


class DiagnosisRoutingTests(TestCase):
    def test_source_function_sink_reaching_candidate_routes_to_ccec(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            source_file = dataset / "pkg" / "driver.py"
            source_file.parent.mkdir(parents=True)
            source_file.write_text(
                "def driver():\n"
                "    payload = source()\n"
                "    factory_type = dynamic_factory([('__array__', 'protocol')])\n"
                "    proxy = factory_type(payload)\n"
                "    consume(proxy)\n",
                encoding="utf-8",
            )
            case_path = root / "case.inference.json"
            case_path.write_text(json.dumps({
                "dataset_dir": str(dataset),
                "source": {"file": "pkg/driver.py", "line": 2, "symbol": "payload"},
                "sink": {"file": "pkg/sink.py", "line": 8},
            }), encoding="utf-8")
            gate = {
                "case": str(case_path),
                "gate_status": "candidate_fn",
                "baseline_status": {
                    "source_hit": True, "sink_hit": True,
                    "call_context_related": True, "complete_taint_path_found": False,
                },
                "callgraph_corridor": {
                    "available": True, "anchors_resolved": False, "path_exists": None,
                    "source_node_count": 1, "sink_node_count": 0,
                    "source_frontier_dangling_count": 1,
                },
                "symbolic_callee": {"present": True, "callgraph": {"dangling_edge_count": 1}},
                "source_forward_frontier": {"available": True},
                "sink_backward_dependency": {"available": True},
                "local_structure_evidence": {
                    "available": True,
                    "kinds": ["assignments", "connectivity_candidates"],
                    "items": {"connectivity_candidates": [{
                        "kind": "receiver_method_call_to_sink_reaching_definition",
                        "boundary_callsite": {
                            "file": "pkg/driver.py", "line": 3, "function": "driver",
                        },
                        "sink_reaching_definitions": [{
                            "file": "pkg/target.py", "line": 17,
                            "sink_path": ["pickle.loads(payload)"],
                        }],
                    }]},
                },
            }

            diagnosis = diagnose_gap(gate)
            gate["callgraph_corridor"].update(anchors_resolved=True, path_exists=False, sink_node_count=1)
            disconnected = diagnose_gap(gate)

        self.assertEqual(disconnected["next_step"], "run_ccec")
        self.assertTrue(disconnected["needs_post_ccec_rediagnosis"])
        self.assertEqual(diagnosis["predicted_gap_type"], "connectivity_gap")
        self.assertEqual(diagnosis["next_step"], "run_ccec")
        self.assertTrue(diagnosis["evidence_features"]["source_rooted_connectivity_candidate"])
        self.assertFalse(diagnosis["evidence_features"]["callgraph_path_proven"])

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

    def test_ctpc_requires_a_proven_source_to_sink_callgraph_path(self) -> None:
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
            "callgraph_corridor": {
                "available": True, "anchors_resolved": True, "path_exists": True,
                "source_node_count": 1, "sink_node_count": 1,
                "source_frontier_dangling_count": 0,
            },
        }

        diagnosis = diagnose_gap(gate)

        self.assertEqual(diagnosis["predicted_gap_type"], "propagation_gap")
        self.assertEqual(diagnosis["classification_source"], "baseline_and_static_evidence_only")
        self.assertGreaterEqual(diagnosis["evidence_scores"]["propagation"], 3)
        self.assertEqual(diagnosis["next_step"], "run_ctpc")
        self.assertTrue(diagnosis["evidence_features"]["callgraph_complete_for_taint_path"])
        self.assertTrue(diagnosis["evidence_features"]["callgraph_path_proven"])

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
        self.assertEqual(diagnosis["confidence"], "low")
        self.assertIsNone(diagnosis["confirmed_gap_type"])
        self.assertEqual(diagnosis["next_step"], "defer")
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

    def test_disconnected_corridor_without_a_local_candidate_only_predicts_connectivity(self) -> None:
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
        self.assertEqual(diagnosis["confidence"], "low")
        self.assertEqual(diagnosis["next_step"], "defer")
        self.assertIsNone(diagnosis["confirmed_gap_type"])
        self.assertFalse(diagnosis["needs_post_ccec_rediagnosis"])

    def test_unrooted_candidate_does_not_force_ccec_before_ctpc(self) -> None:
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

        self.assertEqual(diagnosis["predicted_gap_type"], "propagation_gap")
        self.assertEqual(diagnosis["next_step"], "run_ctpc")
        self.assertFalse(diagnosis["needs_post_ccec_rediagnosis"])
        self.assertTrue(diagnosis["evidence_features"]["callgraph_complete_for_taint_path"])

    def test_global_dangling_and_unrooted_candidate_keep_propagation_route(self) -> None:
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
        self.assertEqual(diagnoses[0]["next_step"], "defer")
        self.assertEqual(diagnoses[0]["confidence"], "low")

    def test_weak_evidence_keeps_the_repair_plan_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gate = Path(tmp) / "gate.json"
            out = Path(tmp) / "diagnosis.json"
            for reachable, kind, alternative in [
                (True, "propagation_gap", "connectivity_gap"),
                (False, "connectivity_gap", "propagation_gap"),
            ]:
                with self.subTest(reachable=reachable):
                    gate.write_text(json.dumps({
                        "gate_status": "candidate_fn",
                        "baseline_status": {"source_hit": True, "sink_hit": True,
                                            "call_context_reachable": reachable},
                    }))
                    report = build_gap_diagnosis_report(gate, out)
                    d = report["diagnosis"]
                    self.assertEqual(d["predicted_gap_type"], kind)
                    self.assertEqual(d["confidence"], "low")
                    self.assertEqual(d["alternative"], alternative)
                    self.assertTrue(d["classification_reason"])
                    self.assertIsNone(d["confirmed_gap_type"])
                    self.assertEqual(d["next_step"], "defer")
                    self.assertEqual(report["selected_repair_order"], [])
                    self.assertEqual(report["repair_order"], [])
                    self.assertFalse(_ctpc_static_gate(d))
