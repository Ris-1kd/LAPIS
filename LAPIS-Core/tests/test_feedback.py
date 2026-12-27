import json
import tempfile
from pathlib import Path
from unittest import TestCase

from lapis.feedback import (
    build_feedback_chain_report,
    build_runtime_feedback,
    contract_fingerprint,
    derive_pattern_obligations,
)


class RuntimeFeedbackTests(TestCase):
    def _ccec_fixture(self, root: Path):
        dataset = root / "dataset"
        dataset.mkdir(exist_ok=True)
        (dataset / "pkg.py").write_text(
            "def entry(value):\n    target(value)\n\ndef target(value):\n    return value\n",
            encoding="utf-8",
        )
        edge = {
            "edge_id": "edge-1",
            "callee": "pkg.target",
            "boundary_callsite": "pkg.py:2:entry:target(value)",
            "target": {"file": "pkg.py", "line": 4, "function": "target", "args": ["value"]},
            "guards": [],
        }
        contract = {"dataset_dir": str(dataset), "candidate_edges": [edge]}
        record = {
            "edge": edge, "matched": True, "file": "pkg.py", "line": 2,
            "callsite": "target(value)", "reason": "materialized call edge matched target fclos",
        }
        return contract, record

    def test_contract_fingerprint_is_order_independent(self) -> None:
        self.assertEqual(contract_fingerprint({"b": 2, "a": 1}), contract_fingerprint({"a": 1, "b": 2}))

    def test_feedback_chain_records_pass_at_and_blindness(self) -> None:
        report = build_feedback_chain_report([
            {"attempt": 1, "validation_status": "accepted", "run_result": "no_finding"},
            {"attempt": 2, "validation_status": "accepted", "run_result": "finding",
             "feedback": {"failure_kind": "complete_trace"}},
        ], max_attempts=3, termination_reason="finding_recovered")
        self.assertTrue(report["success"])
        self.assertEqual(report["pass_at"], 2)
        self.assertEqual(report["attempts_executed"], 2)
        self.assertFalse(report["oracle_accessed"])

    def test_derives_missing_ctpc_patterns_from_static_structure(self) -> None:
        obligations = derive_pattern_obligations({
            "top_k_edges": [{"kind": "dict_literal_key"}],
            "local_structure_evidence": {"scoped_function_evidence": {
                "dict_comprehensions": [{"expr": "{k: v for k, v in args.items()}"}],
                "percent_operations": [{"expr": "query % mapping"}],
            }},
        }, "ctpc")
        self.assertEqual(
            [item["pattern"] for item in obligations],
            ["dict_literal_key", "dict_comprehension_key_preserved", "percent_mapping_key"],
        )

    def test_returned_dict_comprehension_requires_function_summary(self) -> None:
        obligations = derive_pattern_obligations({
            "top_k_edges": [],
            "local_structure_evidence": {"scoped_function_evidence": {
                "dict_comprehensions": [{"function": "escape", "targets": ["$return"]}],
                "percent_operations": [],
            }},
        }, "ctpc")
        self.assertIn("return_fact_from_argument", [item["pattern"] for item in obligations])

    def test_missing_ccec_materialization_is_generic_failure(self) -> None:
        feedback = build_runtime_feedback(
            {"result": "no_finding", "report_dir": "/nonexistent", "contract_consumption": {}},
            "ccec",
        )
        self.assertEqual(feedback["failure_kind"], "runtime_not_materialized")
        self.assertFalse(feedback["contract_materialized"])

    def test_ccec_skip_action_is_not_counted_as_materialization(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            report_dir = Path(temp_dir)
            (report_dir / "lapis-ccec-diagnostics.jsonl").write_text(
                json.dumps({"action": "skip", "matched": False, "reason": "guard mismatch"}) + "\n",
                encoding="utf-8",
            )
            feedback = build_runtime_feedback(
                {
                    "result": "no_finding",
                    "report_dir": str(report_dir),
                    "contract_consumption": {"ccec": {
                        "checkerMatched": 0,
                        "materializedMatched": 0,
                        "postCcecSinkReached": False,
                    }},
                },
                "ccec",
            )
        self.assertFalse(feedback["contract_materialized"])
        self.assertFalse(feedback["frontier_advanced"])
        self.assertEqual(feedback["matched_count"], 0)
        self.assertEqual(feedback["failure_kind"], "runtime_not_materialized")

    def test_ccec_materialization_without_sink_is_frontier_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            contract, record = self._ccec_fixture(root)
            (root / "lapis-ccec-materialized-diagnostics.jsonl").write_text(
                json.dumps(record) + "\n", encoding="utf-8")
            feedback = build_runtime_feedback(
                {"result": "no_finding", "report_dir": str(root),
                 "contract_consumption": {"ccec": {
                     "checkerMatched": 1, "materializedMatched": 1,
                     "postCcecSinkReached": False,
                 }}},
                "ccec", contract=contract,
            )
        self.assertTrue(feedback["contract_materialized"])
        self.assertFalse(feedback["frontier_advanced"])
        self.assertEqual(feedback["failure_kind"], "sink_not_reached_after_ccec")

    def test_ccec_finding_is_authoritative_frontier_progress(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            contract, record = self._ccec_fixture(root)
            (root / "lapis-ccec-materialized-diagnostics.jsonl").write_text(
                json.dumps(record) + "\n", encoding="utf-8")
            feedback = build_runtime_feedback(
                {"result": "finding", "returncode": 0, "report_dir": str(root),
                 "trace_quality": {"endpointValidation": {"accepted": True}},
                 "contract_consumption": {"ccec": {
                     "materializedMatched": 1, "postCcecSinkReached": False,
                 }}},
                "ccec", contract=contract,
            )
        self.assertTrue(feedback["frontier_advanced"])
        self.assertEqual(feedback["failure_kind"], "complete_trace")

    def test_finding_closes_ctpc_loop(self) -> None:
        feedback = build_runtime_feedback(
            {"result": "finding", "returncode": 0, "report_dir": "/nonexistent",
             "trace_quality": {"endpointValidation": {"accepted": True}},
             "contract_consumption": {}},
            "ctpc",
        )
        self.assertEqual(feedback["failure_kind"], "complete_trace")
