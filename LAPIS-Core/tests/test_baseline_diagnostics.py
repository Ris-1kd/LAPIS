import json
import tempfile
import unittest
from pathlib import Path

from lapis.baseline_diagnostics import diagnose_baseline_stability


class BaselineDiagnosticsTests(unittest.TestCase):
    def test_reports_counter_instability_for_same_dataset(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = root / "first.json"
            second = root / "second.json"
            base = {"projectPath": "/dataset", "fileCount": 10, "lineCount": 100}
            first.write_text(json.dumps({**base, "entryPointCount": 1, "markedSourceCount": 1, "matchedSinkCount": 1, "findingCount": 0}))
            second.write_text(json.dumps({**base, "entryPointCount": 0, "markedSourceCount": 0, "matchedSinkCount": 0, "findingCount": 0}))
            report = diagnose_baseline_stability([first, second], root / "report.json")

        self.assertTrue(report["same_dataset_shape"])
        self.assertFalse(report["stable_endpoint_counters"])
        self.assertEqual(report["diagnosis"], "endpoint_matching_or_symbol_interpretation_instability")

    def test_reports_stable_counters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            summaries = []
            for index in range(2):
                path = root / f"run-{index}.json"
                path.write_text(json.dumps({"projectPath": "/dataset", "fileCount": 1, "lineCount": 3, "entryPointCount": 1, "markedSourceCount": 1, "matchedSinkCount": 1, "findingCount": 1}))
                summaries.append(path)
            report = diagnose_baseline_stability(summaries, root / "report.json")

        self.assertEqual(report["diagnosis"], "stable")
