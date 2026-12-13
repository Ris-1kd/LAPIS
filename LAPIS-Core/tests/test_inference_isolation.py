import json
import inspect
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.e2e import INFERENCE_FORBIDDEN_CASE_KEYS, _write_inference_case
from lapis import diagnosis, e2e, gate, prompt


class InferenceIsolationTests(TestCase):
    def test_inference_modules_do_not_read_reference_labels_or_prebuilt_ctpc(self) -> None:
        sources = "\n".join(inspect.getsource(module) for module in (diagnosis, gate, e2e))
        self.assertNotIn('case.get("gap_type")', sources)
        self.assertNotIn('case.get("repair_branch")', sources)
        self.assertNotIn("_existing_ctpc", sources)
        self.assertNotIn("_default_oracle", sources)
        self.assertNotIn("python-multipart", inspect.getsource(prompt._static_ccec_evidence))

    def test_runtime_case_has_no_reference_answers_or_identity(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root / "case.json"
            case.write_text(json.dumps({
                "case_id": "CVE-known",
                "project": "known-project",
                "affected_version": "1.0",
                "vulnerability": "known vulnerability",
                "gap_type": "connectivity_gap",
                "repair_branch": "ccec",
                "category": "缺失调用边",
                "difficulty": "easy",
                "breakpoint": {"frontier": "the answer"},
                "expected_result": "finding",
                "observed_callsite": {"file": "answer.py", "line": 7},
                "dataset_dir": "dataset",
                "rule_file": "rules/rule.json",
                "source": {"file": "source.py"},
                "sink": {"file": "sink.py"},
                "analysis_scope": {"functions_of_interest": ["Known.correct.chain"]},
            }), encoding="utf-8")

            inference_path = _write_inference_case(case, root / "run/inputs/case.inference.json")
            inference = json.loads(inference_path.read_text(encoding="utf-8"))

        self.assertFalse(INFERENCE_FORBIDDEN_CASE_KEYS & inference.keys())
        self.assertTrue(Path(inference["dataset_dir"]).is_absolute())
        self.assertTrue(inference["inference_policy"]["answer_labels_removed"])
        self.assertEqual(inference["analysis_scope"]["functions_of_interest"], [])
