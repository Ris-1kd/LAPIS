import json
import tempfile
import unittest
from pathlib import Path

from lapis.validator import validate_ctpc


class ExpectedOutcomeTests(unittest.TestCase):
    def test_generated_expected_file_cannot_relabel_must_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = root / "contract.json"
            contract.write_text(json.dumps({"propagation_edges": []}))
            for name in ("must-flow", "must-not-flow", "must-kill"):
                sample = root / "validation" / name
                sample.mkdir(parents=True)
                (sample / "case.py").write_text("value = 'safe'\n")
                (sample / "expected.json").write_text(json.dumps({"expected": "no_finding"}))
            result = validate_ctpc(contract, root / "validation", root / "out")
            positive = next(x for x in result["sample_results"] if x["sample"] == "must-flow")
            self.assertEqual(positive["expected"], "finding")
            self.assertEqual(positive["declared_expected"], "no_finding")
            self.assertFalse(positive["passed"])
            self.assertNotEqual(result["status"], "accepted")
