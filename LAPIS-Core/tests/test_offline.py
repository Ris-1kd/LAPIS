import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree

from lapis.offline import failures, load


class OfflineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def file(self, name, data):
        path = self.root / name
        path.write_text(data, encoding="utf-8")
        return path

    def evaluate(self, mode, ref, pred, *options):
        header = "task,item_id,label\n"
        out = self.root / "result.json"
        subprocess.run([sys.executable, "-m", "lapis", "offline-" + mode,
                        "--reference", self.file("ref", header + ref),
                        "--predictions", self.file("pred", header + pred),
                        "--out", out, *options], check=True, capture_output=True)
        return json.loads(out.read_text())

    def test_rules(self):
        result = self.evaluate("rules", "source,1,positive\nsource,2,positive",
                               "source,1,positive", "--prompt", self.file("prompt", "CVE-2024-1234 secretterm"),
                               "--forbidden", self.file("terms", "SecretTerm"))
        self.assertEqual(result["metrics"]["source"]["recall_all_positives"], 0.5)
        self.assertEqual(result["leakage_signals"]["distinct_forbidden_terms"], 1)
        self.assertEqual(result["leakage_signals"]["cve_id"], 1)
        self.assertNotIn("secretterm", json.dumps(result))

    def test_pairs_and_abstentions(self):
        ref = "example,1,positive\nexample,2,negative\nchain,1,match"
        pred = "example,1,negative\nexample,2,unknown\nchain,1,match"
        scores = self.evaluate("reviews", ref, pred)["metrics"]["example"]
        self.assertEqual(scores["false_reject_rate_decided"], 1)
        self.assertIsNone(scores["false_accept_rate_decided"])
        other = self.file("other", "task,item_id,label\nexample,1,positive\nexample,2,negative")
        result = self.evaluate("ablation", ref, pred, "--second", other)["comparison"]
        self.assertEqual(result["example"]["gained"], 1)
        self.assertEqual(result["example"]["excluded"], 1)
        self.assertIsNone(result["chain"]["delta"])
        ElementTree.parse(self.root / "result.svg")
        self.assertIn("N/A", (self.root / "result.md").read_text())

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            load(self.file("dup", "task,item_id,label\nexample,1,positive\nexample,1,negative"))

    def test_missing_detail(self):
        path = self.file("suite", '[{"case_id":"x","closure_accepted":false,"final_result":"runner_error"}]')
        self.assertEqual(failures(path)["signals"], {"execution_error": 1, "missing_detail": 1})
