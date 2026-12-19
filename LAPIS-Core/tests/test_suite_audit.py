import json
import tempfile
import unittest
from pathlib import Path

from lapis.suite_audit import audit_benchmark_suite


class SuiteAuditTests(unittest.TestCase):
    def test_audits_endpoint_and_contract_stages_by_category(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_dir = root / "reports" / "case-1"
            case_dir.mkdir(parents=True)
            inference_case = root / "case.inference.json"
            inference_case.write_text(json.dumps({
                "endpoint_rule_generation": {"status": "accepted"},
                "endpoint_baseline_action": "continue",
                "endpoint_runtime_action": "diagnose_gap",
            }))
            baseline = root / "baseline.json"
            baseline.write_text(json.dumps({
                "summary": {"entryPointCount": 1, "markedSourceCount": 1, "matchedSinkCount": 1, "findingCount": 0},
                "contract_consumption": {"ccec": {"materializedMatched": 1}, "ctpc": {"forcedFindings": 1}},
            }))
            final = root / "final.json"
            final.write_text(json.dumps({
                "contract_consumption": {"ccec": {"materializedMatched": 1}, "ctpc": {"forcedFindings": 1}},
            }))
            report = case_dir / "end_to_end_report.json"
            report.write_text(json.dumps({
                "inference_case": str(inference_case),
                "artifacts": {"baseline_run": str(baseline), "final_run": str(final)},
                "inference_result": {
                    "predicted_gap_type": "mixed_case", "effective_gap_type": "mixed_case",
                    "executed_repair_order": ["ccec", "ctpc"], "final_result": "finding",
                    "closure_accepted": True, "closure_failures": [],
                },
                "closure_validation": {
                    "ccec_llm_b_review": {"status": "accepted"},
                    "ctpc_llm_b_review": {"status": "accepted"},
                    "trace_validation": {"accepted": True},
                },
            }))
            suite = root / "suite.json"
            suite.write_text(json.dumps({"cases": [{"case_id": "case-1", "category": "mixed_case", "report": str(report)}]}))
            result = audit_benchmark_suite(suite, root / "audit.json")

        group = result["categories"]["mixed_case"]
        self.assertEqual(group["endpoint_rules_accepted"], 1)
        self.assertEqual(group["ccec_consumed"], 1)
        self.assertEqual(group["ctpc_consumed"], 1)
        self.assertEqual(group["trace_accepted"], 1)
        self.assertEqual(group["closure_accepted"], 1)
        self.assertEqual(group["endpoint_runtime_actions"], {"diagnose_gap": 1})
