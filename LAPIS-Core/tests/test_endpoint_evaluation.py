import json
import tempfile
import unittest
from pathlib import Path

from lapis.endpoint_evaluation import evaluate_splits, export_frozen_predictions


class EndpointEvaluationTests(unittest.TestCase):
    def test_export_marks_selected_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            freeze = root / "freeze.json"
            candidates = root / "candidates.json"
            output = root / "predictions.csv"
            freeze.write_text(json.dumps({
                "status": "accepted",
                "rules": [{"entrypoint_id": "e1", "source_id": "s1", "sink_id": "k2"}],
            }))
            candidates.write_text(json.dumps({
                "entrypoints": [{"id": "e1"}, {"id": "e2"}],
                "sources": [{"id": "s1"}],
                "sinks": [{"id": "k1"}, {"id": "k2"}],
            }))
            export_frozen_predictions(freeze, candidates, output)
            rows = output.read_text().splitlines()

        self.assertIn("entrypoint,e1,positive", rows)
        self.assertIn("entrypoint,e2,negative", rows)
        self.assertIn("sink,k2,positive", rows)
        self.assertIn("sink,k1,negative", rows)

    def test_development_and_test_metrics_are_kept_separate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            header = "task,item_id,label\n"
            dev_ref = root / "dev-reference.csv"
            dev_pred = root / "dev-predictions.csv"
            test_ref = root / "test-reference.csv"
            test_pred = root / "test-predictions.csv"
            dev_ref.write_text(header + "entrypoint,e1,positive\nsource,s1,positive\nsink,k1,negative\n")
            dev_pred.write_text(header + "entrypoint,e1,positive\nsource,s1,positive\nsink,k1,negative\n")
            test_ref.write_text(header + "entrypoint,e2,positive\nsource,s2,positive\nsink,k2,negative\n")
            test_pred.write_text(header + "entrypoint,e2,negative\nsource,s2,positive\nsink,k2,positive\n")
            out = root / "report.json"
            report = evaluate_splits(dev_ref, dev_pred, test_ref, test_pred, out)
            saved = json.loads(out.read_text())

        self.assertEqual(report, saved)
        self.assertEqual(report["development"]["metrics"]["entrypoint"]["precision"], 1)
        self.assertEqual(report["test"]["metrics"]["entrypoint"]["false_reject"], 1)
        self.assertEqual(report["test"]["metrics"]["sink"]["false_accept"], 1)


if __name__ == "__main__":
    unittest.main()
