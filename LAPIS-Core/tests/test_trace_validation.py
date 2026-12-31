import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.trace_validation import validate_finding_trace


class TraceValidationTests(TestCase):
    def test_static_route_follows_chained_reviewed_ccec_dispatches(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.py").write_text(
                "value = source()\n"
                "def outer(value):\n"
                "    inner(value)\n"
                "def inner(value):\n"
                "    items = []\n"
                "    items.append(value)\n"
                "    sink(items)\n"
                "outer(value)\n",
                encoding="utf-8",
            )
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 3, "snippet": {"affectedNodeName": "LAPIS CTPC transfer"}}}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 1}}, "message": {"text": "SOURCE"}, "kinds": ["source"]}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 7}}, "message": {"text": "SINK"}, "kinds": ["sink"]}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")
            evidence = {
                "runtime_probe": {},
                "static_dataflow_path_proven": True,
                "ctpc_static_path_covered": True,
                "static_path_edges": [
                    {"kind": "source_anchor", "evidence": {"file": "case.py", "line": 1}},
                    {"kind": "call_argument_to_parameter", "evidence": {"file": "case.py", "line": 8}},
                    {"kind": "call_argument_to_parameter", "evidence": {"file": "case.py", "line": 3}},
                    {"kind": "sequence_append_element", "evidence": {"file": "case.py", "line": 6}},
                    {"kind": "sink_argument", "evidence": {"file": "case.py", "line": 7}},
                ],
                "ccec_review_accepted": True,
                "ccec_application_reliable": True,
                "ccec_verified_materialized_edge_count": 2,
                "reviewed_ccec_path_joined": True,
                "ccec_dispatches": [
                    {"edge_id": "entry", "callsite_file": "case.py", "callsite_line": 8,
                     "runtime_match_count": 1, "target_file": "case.py", "target_line": 2,
                     "target_function": "outer"},
                    {"edge_id": "nested", "callsite_file": "case.py", "callsite_line": 3,
                     "runtime_match_count": 1, "target_file": "case.py", "target_line": 4,
                     "target_function": "inner"},
                ],
                "yasa_source_count": 1,
                "yasa_sink_count": 1,
                "yasa_post_ccec_sink_reached": True,
                "ctpc_review_accepted": True,
                "ctpc_forced_findings": 1,
                "ctpc_final_run_finding": True,
            }
            report = validate_finding_trace(
                sarif,
                root,
                expected_source={"file": "case.py", "line": 1, "symbol": "value", "expr": "value = source()"},
                expected_sink={"file": "case.py", "line": 7, "callee": "sink", "argument": "items"},
                runtime_path_evidence=evidence,
            )

        self.assertTrue(report["accepted"], report["findings"][0]["thread_flows"][0]["failures"])
        self.assertEqual(report["acceptance_basis"], "static_dataflow_graph_plus_reviewed_ccec_and_ctpc_path")

    def test_accepts_adjacent_executable_source_anchor(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "loader.py").write_text("def load(file):\n    value = file\n    sink(value)\n", encoding="utf-8")
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///loader.py"}, "region": {"startLine": 2}}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///loader.py"}, "region": {"startLine": 3}}}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")
            report = validate_finding_trace(
                sarif,
                root,
                expected_source={"file": "loader.py", "line": 1, "symbol": "file", "expr": "def load("},
                expected_sink={"file": "loader.py", "line": 3, "callee": "sink", "expr": "sink(value)"},
            )
        self.assertTrue(report["accepted"])
        self.assertTrue(report["findings"][0]["expected_source_present"])

    def test_accepts_existing_source_to_sink_locations(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.py").write_text("source()\nsink(value)\n", encoding="utf-8")
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 1}}, "message": {"text": "SOURCE"}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 2}}, "message": {"text": "SINK"}}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")
            report = validate_finding_trace(
                sarif,
                root,
                expected_source={"file": "case.py", "line": 1},
                expected_sink={"file": "case.py", "line": 2, "callee": "sink"},
            )

        self.assertTrue(report["accepted"])

    def test_static_path_proof_does_not_require_runtime_probe(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.py").write_text("source()\nvalue = source_value\nsink(value)\n", encoding="utf-8")
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 1, "snippet": {"affectedNodeName": "LAPIS CTPC source anchor"}}}, "message": {"text": "SOURCE"}, "kinds": ["source"]}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 2, "snippet": {"affectedNodeName": "LAPIS CTPC assignment edge"}}}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 3, "snippet": {"affectedNodeName": "sink"}}}, "message": {"text": "SINK"}, "kinds": ["sink"]}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")
            evidence = {
                "runtime_probe": {},
                "static_dataflow_path_proven": True,
                "ctpc_static_path_covered": True,
                "static_path_edges": [
                    {"kind": "source_anchor", "evidence": {"file": "case.py", "line": 1}},
                    {"kind": "call_argument_to_parameter", "evidence": {"file": "case.py", "line": 2}},
                    {"kind": "sink_argument", "evidence": {"file": "case.py", "line": 3}},
                ],
                "ccec_review_accepted": True,
                "ccec_application_reliable": True,
                "ccec_verified_materialized_edge_count": 1,
                "ccec_dispatches": [{"edge_id": "e1", "callsite_file": "case.py", "callsite_line": 2, "runtime_match_count": 1}],
                "reviewed_ccec_path_joined": True,
                "yasa_source_count": 1,
                "yasa_sink_count": 1,
                "yasa_post_ccec_sink_reached": True,
                "ctpc_review_accepted": True,
                "ctpc_forced_findings": 1,
                "ctpc_final_run_finding": True,
            }
            report = validate_finding_trace(
                sarif, root,
                expected_source={"file": "case.py", "line": 1},
                expected_sink={"file": "case.py", "line": 3, "callee": "sink"},
                runtime_path_evidence=evidence,
            )
        self.assertTrue(report["accepted"])
        self.assertEqual(report["acceptance_basis"], "static_dataflow_graph_plus_reviewed_ccec_and_ctpc_path")

    def test_static_route_accepts_parameter_first_use_before_sink(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.py").write_text(
                "def load(path):\n    value = path\n    sink(value)\n",
                encoding="utf-8",
            )
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 2, "snippet": {"affectedNodeName": "LAPIS CTPC parameter flow"}}}, "message": {"text": "SOURCE"}, "kinds": ["source"]}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 3, "snippet": {"affectedNodeName": "sink"}}}, "message": {"text": "SINK"}, "kinds": ["sink"]}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")
            evidence = {
                "runtime_probe": {},
                "static_dataflow_path_proven": True,
                "ctpc_static_path_covered": True,
                "static_path_edges": [
                    {"kind": "source_anchor", "evidence": {"file": "case.py", "line": 1}},
                    {"kind": "call_argument_to_parameter", "evidence": {"file": "case.py", "line": 2}},
                    {"kind": "sink_argument", "evidence": {"file": "case.py", "line": 3}},
                ],
                "ccec_review_accepted": True,
                "ccec_application_reliable": True,
                "ccec_verified_materialized_edge_count": 1,
                "ccec_dispatches": [{"edge_id": "e1", "callsite_file": "case.py", "callsite_line": 2, "runtime_match_count": 1}],
                "reviewed_ccec_path_joined": True,
                "yasa_source_count": 1,
                "yasa_sink_count": 1,
                "yasa_post_ccec_sink_reached": True,
                "ctpc_review_accepted": True,
                "ctpc_forced_findings": 1,
                "ctpc_final_run_finding": True,
            }
            report = validate_finding_trace(
                sarif,
                root,
                expected_source={"file": "case.py", "line": 1, "symbol": "path", "expr": "def load("},
                expected_sink={"file": "case.py", "line": 3, "callee": "sink"},
                runtime_path_evidence=evidence,
            )

        self.assertTrue(report["accepted"])
        self.assertFalse(report["strict_actual_trace_accepted"])
        self.assertTrue(report["findings"][0]["expected_source_present"])

    def test_runtime_probe_primitive_value_at_sink_proves_route(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.py").write_text("value = source()\ncallee(value)\nsink(value)\n", encoding="utf-8")
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 1}}, "message": {"text": "SOURCE"}, "kinds": ["source"]}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 2, "snippet": {"affectedNodeName": "LAPIS CCEC materialized edge"}}}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 3}}, "message": {"text": "SINK"}, "kinds": ["sink"]}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")
            evidence = {
                "runtime_probe": {
                    "status": "accepted", "accepted": True,
                    "source": {"kind": "assignment_call", "file": "case.py", "line": 1,
                               "assignment_observed": True, "call_return_identity_matches_assignment": True},
                    "sink": {"file": "case.py", "line": 3, "source_identity_at_argument": False,
                             "source_value_contained_at_argument": True, "invocation_count": 1},
                    "identity_path_observations": [
                        {"file": "case.py", "line": 1}, {"file": "case.py", "line": 2}, {"file": "case.py", "line": 3},
                    ],
                },
                "ccec_review_accepted": True,
                "ccec_application_reliable": True,
                "ccec_verified_materialized_edge_count": 1,
                "ccec_dispatches": [{"edge_id": "e1", "callsite_file": "case.py", "callsite_line": 2, "runtime_match_count": 1}],
                "yasa_source_count": 1, "yasa_sink_count": 1, "yasa_post_ccec_sink_reached": True,
                "ctpc_review_accepted": True, "ctpc_forced_findings": 1, "ctpc_final_run_finding": True,
            }
            report = validate_finding_trace(
                sarif, root,
                expected_source={"file": "case.py", "line": 1},
                expected_sink={"file": "case.py", "line": 3, "callee": "sink"},
                runtime_path_evidence=evidence,
            )
        self.assertTrue(report["accepted"])
        self.assertTrue(report["runtime_path_evidence"]["accepted"])

    def test_runtime_target_body_joins_materialized_callback_edge(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.py").write_text(
                "value = source()\n"
                "def target(value):\n"
                "    inner(value)\n"
                "sink(value)\n"
                "target(value)\n",
                encoding="utf-8",
            )
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 1}}, "message": {"text": "SOURCE"}, "kinds": ["source"]}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 3, "snippet": {"affectedNodeName": "LAPIS CTPC target-body propagation"}}}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 4}}, "message": {"text": "SINK"}, "kinds": ["sink"]}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")
            evidence = {
                "runtime_probe": {
                    "status": "accepted", "accepted": True,
                    "source": {"kind": "assignment_call", "file": "case.py", "line": 1,
                               "assignment_observed": True, "call_return_identity_matches_assignment": True},
                    "sink": {"file": "case.py", "line": 4, "source_identity_at_argument": True,
                             "source_value_contained_at_argument": False, "invocation_count": 1},
                    "identity_path_observations": [
                        {"file": "case.py", "line": 1, "function": ""},
                        {"file": "case.py", "line": 3, "function": "target"},
                        {"file": "case.py", "line": 4, "function": ""},
                    ],
                },
                "ccec_review_accepted": True,
                "ccec_application_reliable": True,
                "ccec_verified_materialized_edge_count": 1,
                "ccec_dispatches": [{
                    "edge_id": "callback-1", "callsite_file": "case.py", "callsite_line": 5,
                    "runtime_match_count": 1, "target_file": "case.py", "target_line": 2,
                    "target_function": "target",
                }],
                "yasa_source_count": 1, "yasa_sink_count": 1, "yasa_post_ccec_sink_reached": True,
                "ctpc_review_accepted": True, "ctpc_forced_findings": 1, "ctpc_final_run_finding": True,
            }
            report = validate_finding_trace(
                sarif, root,
                expected_source={"file": "case.py", "line": 1, "symbol": "value", "expr": "value = source()"},
                expected_sink={"file": "case.py", "line": 4, "callee": "sink"},
                runtime_path_evidence=evidence,
            )
        self.assertTrue(report["accepted"])
        self.assertTrue(report["runtime_path_evidence"]["accepted"])

    def test_runtime_path_ignores_consumed_dispatches_not_taken_by_probe(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.py").write_text(
                "value = source()\n"
                "def target(value):\n"
                "    sink(value)\n"
                "target(value)\n"
                "unused(value)\n",
                encoding="utf-8",
            )
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 1}}, "message": {"text": "SOURCE"}, "kinds": ["source"]}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 3}}, "message": {"text": "SINK"}, "kinds": ["sink"]}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")
            evidence = {
                "runtime_probe": {
                    "status": "accepted", "accepted": True,
                    "source": {"kind": "assignment_call", "file": "case.py", "line": 1,
                               "assignment_observed": True, "call_return_identity_matches_assignment": True},
                    "sink": {"file": "case.py", "line": 3, "callee": "sink", "argument": "value",
                             "source_identity_at_argument": True, "invocation_count": 1,
                             "observations": [{"execution_stack": [
                                 {"file": "case.py", "line": 3, "function": "target"},
                                 {"file": "case.py", "line": 4, "function": ""},
                             ]}]},
                },
                "ccec_review_accepted": True,
                "ccec_application_reliable": True,
                "ccec_verified_materialized_edge_count": 2,
                "reviewed_ccec_path_joined": True,
                "ccec_dispatches": [
                    {"edge_id": "taken", "callsite_file": "case.py", "callsite_line": 4,
                     "runtime_match_count": 1, "target_file": "case.py", "target_line": 2,
                     "target_function": "target"},
                    {"edge_id": "not-taken", "callsite_file": "case.py", "callsite_line": 5,
                     "runtime_match_count": 1, "target_file": "case.py", "target_line": 2,
                     "target_function": "target"},
                ],
                "yasa_source_count": 1, "yasa_sink_count": 1, "yasa_post_ccec_sink_reached": True,
                "ctpc_review_accepted": True, "ctpc_forced_findings": 1, "ctpc_final_run_finding": True,
            }
            report = validate_finding_trace(
                sarif, root,
                expected_source={"file": "case.py", "line": 1, "symbol": "value", "expr": "value = source()"},
                expected_sink={"file": "case.py", "line": 3, "callee": "sink", "argument": "value"},
                runtime_path_evidence=evidence,
            )
        self.assertTrue(report["accepted"])

    def test_matches_case_endpoints_across_source_and_poc_roots(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "poc").mkdir()
            (root / "source").mkdir()
            (root / "poc" / "driver.py").write_text("value = source()\n", encoding="utf-8")
            (root / "source" / "lib.py").write_text("sink(value)\n", encoding="utf-8")
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///driver.py"}, "region": {"startLine": 1}}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///lib.py"}, "region": {"startLine": 1}}}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")

            report = validate_finding_trace(
                sarif,
                root,
                expected_source={"file": "driver.py", "line": 1},
                expected_sink={"file": "lib.py", "line": 1},
            )

        self.assertTrue(report["accepted"])
        self.assertTrue(report["findings"][0]["expected_source_present"])
        self.assertTrue(report["findings"][0]["expected_sink_present"])

    def test_runtime_identity_route_can_supply_source_anchor_missing_from_sarif(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.py").write_text(
                "def target(value):\n"
                "    sink(value)\n"
                "value = source()\n"
                "target(value)\n",
                encoding="utf-8",
            )
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 2, "snippet": {"affectedNodeName": "LAPIS CTPC transfer"}}}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 2}}, "message": {"text": "SINK"}, "kinds": ["sink"]}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")
            evidence = {
                "runtime_probe": {
                    "schema_version": "lapis.runtime_identity_probe.v1",
                    "status": "accepted",
                    "accepted": True,
                    "source": {
                        "kind": "assignment_call", "file": "case.py", "line": 3,
                        "assignment_observed": True,
                        "call_return_identity_matches_assignment": True,
                        "selected_identity_observed": True,
                    },
                    "sink": {
                        "file": "case.py", "line": 2, "callee": "sink", "argument": "value",
                        "source_identity_at_argument": True, "invocation_count": 1,
                        "observations": [{"execution_stack": [
                            {"file": "case.py", "line": 2, "function": "target"},
                            {"file": "case.py", "line": 4, "function": ""},
                        ]}],
                    },
                    "identity_path_observations": [
                        {"file": "case.py", "line": 3, "function": ""},
                        {"file": "case.py", "line": 2, "function": "target"},
                        {"file": "case.py", "line": 4, "function": ""},
                    ],
                },
                "static_dataflow_path_proven": False,
                "ctpc_static_path_covered": False,
                "static_path_edges": [],
                "ccec_review_accepted": True,
                "ccec_application_reliable": True,
                "ccec_verified_materialized_edge_count": 1,
                "reviewed_ccec_path_joined": True,
                "ccec_dispatches": [{
                    "edge_id": "ccec-1", "callsite_file": "case.py", "callsite_line": 4,
                    "runtime_match_count": 1, "target_file": "case.py", "target_line": 1,
                    "target_function": "target",
                }],
                "yasa_source_count": 1,
                "yasa_sink_count": 1,
                "yasa_post_ccec_sink_reached": True,
                "ctpc_review_accepted": True,
                "ctpc_forced_findings": 1,
                "ctpc_final_run_finding": True,
            }
            report = validate_finding_trace(
                sarif,
                root,
                expected_source={"file": "case.py", "line": 3, "symbol": "value", "expr": "value = source()"},
                expected_sink={"file": "case.py", "line": 2, "callee": "sink", "argument": "value"},
                runtime_path_evidence=evidence,
            )

        self.assertTrue(report["accepted"])
        self.assertEqual(report["acceptance_basis"], "runtime_identity_probe_plus_reviewed_ctpc_path")
        self.assertFalse(report["findings"][0]["expected_source_present"])
        self.assertTrue(report["runtime_path_evidence"]["accepted"])
