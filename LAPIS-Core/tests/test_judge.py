import hashlib
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from lapis.judge import judge_frozen_result


class FrozenCveJudgeTests(TestCase):
    def test_judge_requires_freeze_before_opening_oracle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inference = root / "inference.json"
            oracle = root / "oracle.json"
            inference.write_text(json.dumps({"schema_version": "lapis.blind_inference.v1"}))
            oracle.write_text("{}")
            with self.assertRaisesRegex(ValueError, "not frozen"):
                judge_frozen_result(inference, oracle, root / "judge.json", SimpleNamespace(model="b"))

    def test_judge_writes_structured_post_freeze_verdict(self):
        verdict = {
            "finding_trace_complete": True, "official_cve_consistent": True,
            "source_matches_official_entry": True, "sink_matches_official_impact": True,
            "chain_matches_official_causal_path": True, "unsupported_or_extra_edges": [],
            "missing_official_steps": [], "verdict": "consistent", "reason": "trace matches", "confidence": 0.9,
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inference = root / "inference.json"
            oracle = root / "oracle.json"
            inference.write_text(json.dumps({"schema_version": "lapis.blind_inference.v1", "oracle_accessed": False}))
            inference.with_suffix(".sha256").write_text(hashlib.sha256(inference.read_bytes()).hexdigest() + "  inference.json\n")
            oracle.write_text(json.dumps({"official_cve": "CVE-2099-1", "expected_chain": []}))
            with patch("lapis.judge.chat_text", return_value=json.dumps(verdict)):
                report = judge_frozen_result(inference, oracle, root / "judge.json", SimpleNamespace(model="b"))
        self.assertTrue(report["freeze"]["verified"])
        self.assertFalse(report["repair_feedback_permitted"])
        self.assertEqual(report["judgement"]["verdict"], "consistent")
