import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.ccec_experiment import summarize_ccec_blind_suite


class CcecBlindSuiteTests(TestCase):
    def test_summarizes_success_after_feedback_and_freeze(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root / "case-a"
            (case / "ccec").mkdir(parents=True)
            chain = case / "ccec" / "feedback_chain.json"
            chain.write_text(json.dumps({
                "attempts_generated": 2,
                "attempts_executed": 2,
                "pass_at": 2,
                "success": True,
                "termination_reason": "finding_recovered",
                "attempts": [
                    {"feedback": {"failure_kind": "runtime_not_materialized"}},
                    {"feedback": {"failure_kind": "complete_trace"}},
                ],
            }), encoding="utf-8")
            inference = case / "end_to_end_report.json"
            inference.write_text(json.dumps({
                "schema_version": "lapis.blind_inference.v1",
                "case_key": "blind-a",
                "oracle_accessed": False,
                "artifacts": {"ccec_feedback_chain": str(chain)},
                "inference_result": {
                    "predicted_gap_type": "connectivity_gap",
                    "selected_repair_order": ["ccec"],
                    "final_result": "finding",
                },
            }), encoding="utf-8")
            inference.with_suffix(".sha256").write_text("0" * 64, encoding="utf-8")
            (case / "trace_validation.json").write_text(json.dumps({"accepted": True}), encoding="utf-8")

            report = summarize_ccec_blind_suite(root, root / "suite.json")

        self.assertEqual(report["success_count"], 1)
        self.assertEqual(report["trace_evaluated_count"], 1)
        self.assertEqual(report["correct_finding_count"], 1)
        self.assertEqual(report["pass_with_feedback"], 1)
        self.assertEqual(report["failure_kind_counts"], {"runtime_not_materialized": 1})
        self.assertEqual(report["frozen_count"], 1)
        self.assertEqual(report["oracle_isolation_count"], 1)
