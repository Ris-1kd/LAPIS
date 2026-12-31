import json
import tempfile
from pathlib import Path
from unittest import TestCase

from lapis.contract_review import _matching_static_path_transfer
from lapis.diagnosis import diagnose_gap


class ReplayStaticEvidenceCompatibilityTests(TestCase):
    def test_static_transfer_accepts_equivalent_python_string_quote_styles(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "store.py"
            source.write_text(
                "def read(self, section, option):\n"
                "    return self.config[section][option]['value']\n",
                encoding="utf-8",
            )
            edge = {
                "edge_id": "e-store-return",
                "event": "function_call",
                "pattern": {
                    "kind": "static_evidence_transfer",
                    "operator": "object_field_receiver_alias",
                },
                "from": {
                    "fact": "mapping_value",
                    "expr": 'self.config[section][option]["value"]',
                },
                "to": {"fact": "tainted_symbol", "expr": "$return"},
                "evidence": {
                    "file": "store.py",
                    "line": 2,
                    "code": "return self.config[section][option]['value']",
                },
            }
            evidence = {
                "static_dataflow_graph": {
                    "path_found": True,
                    "nodes": [
                        {
                            "id": "store",
                            "access_path": "self.config[section][option]['value']",
                        },
                        {"id": "return", "access_path": "$return"},
                    ],
                    "path_edges": [{
                        "kind": "object_field_receiver_alias",
                        "from": "store",
                        "to": "return",
                        "evidence": edge["evidence"],
                    }],
                },
            }

            witness = _matching_static_path_transfer(edge, evidence, root)

        self.assertIsNotNone(witness)
        self.assertEqual(witness["operator"], "object_field_receiver_alias")

    def test_joined_reviewed_ccec_path_routes_residual_propagation_to_ctpc(self):
        sink_id = "sink.py::Worker.run::sink:execute"
        gate = {
            "gate_status": "candidate_fn",
            "baseline_status": {
                "source_hit": True,
                "sink_hit": True,
                "complete_taint_path_found": False,
            },
            "callgraph_corridor": {
                "available": True,
                "anchors_resolved": True,
                "path_exists": False,
                "source_node_count": 1,
                "sink_node_count": 1,
                "source_frontier_dangling_count": 1,
            },
            "symbolic_callee": {"present": True, "callgraph": {"dangling_edge_count": 1}},
            "source_forward_frontier": {"available": True},
            "sink_backward_dependency": {"available": True},
            "local_structure_evidence": {
                "available": True,
                "kinds": ["assignments", "calls"],
                "items": {},
            },
            "call_boundary_diagnostics": {"local_ccec_review_requests": [{"line": 22}]},
            "static_dataflow_graph": {
                "path_found": True,
                "path_edge_count": 2,
                "source_node": "source.py::API.load::source:value",
                "sink_node": sink_id,
                "nodes": [{
                    "id": sink_id,
                    "file": "sink.py",
                    "function": "run",
                    "owner_class": "Worker",
                }],
                "path_edges": [
                    {
                        "kind": "call_argument_to_parameter",
                        "from": "source",
                        "to": "sink-value",
                        "evidence": {"file": "source.py", "line": 12, "code": "Worker(value)"},
                    },
                    {
                        "kind": "sink_argument",
                        "from": "sink-value",
                        "to": sink_id,
                        "evidence": {"file": "sink.py", "line": 31, "code": "execute(value)"},
                    },
                ],
                "reviewed_ccec_dispatches": [{
                    "edge_id": "accepted-worker-load",
                    "callsite_file": "sink.py",
                    "callsite_line": 22,
                    "target_identity": "pkg.Worker.run",
                    "runtime_match_count": 1,
                }],
            },
        }

        diagnosis = diagnose_gap(gate)

        self.assertTrue(diagnosis["evidence_features"]["reviewed_ccec_path_joined"])
        self.assertEqual(diagnosis["predicted_gap_type"], "propagation_gap")
        self.assertEqual(diagnosis["next_step"], "run_ctpc")


if __name__ == "__main__":
    import unittest

    unittest.main()
