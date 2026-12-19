import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lapis.endpoint_rules import generate_endpoint_rules, index_endpoint_candidates


class EndpointRuleTests(unittest.TestCase):
    def test_indexes_and_freezes_reviewed_endpoint_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            dataset.mkdir()
            (dataset / "api.py").write_text(
                "@app.get('/download')\n"
                "def download(filename):\n"
                "    return open(filename)\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)
            entry = index["entrypoints"][0]
            source = index["sources"][0]
            sink = index["sinks"][0]
            generated = {
                "rules": [{
                    "rule_id": "rule-1",
                    "threat_kind": "path_traversal",
                    "entrypoint_id": entry["id"],
                    "source_id": source["id"],
                    "sink_id": sink["id"],
                    "reason": "registered external parameter reaches file open",
                    "evidence_refs": ["api.py:1", "api.py:3"],
                }]
            }
            reviewed = {
                "reviews": [{
                    "rule_id": "rule-1",
                    "verdict": "supported",
                    "issue_type": "none",
                    "evidence_refs": ["api.py:1", "api.py:3"],
                    "reason": "route parameter and open argument are grounded",
                    "revision_constraints": [],
                }]
            }
            with patch(
                "lapis.endpoint_rules.chat_text",
                side_effect=[json.dumps(generated), json.dumps(reviewed)],
            ):
                freeze_path = generate_endpoint_rules(
                    dataset,
                    root / "out",
                    SimpleNamespace(model="generator"),
                    SimpleNamespace(model="reviewer"),
                )

            freeze = json.loads(freeze_path.read_text())
            yasa = json.loads((root / "out" / "yasa-rules.json").read_text())

        self.assertEqual(freeze["status"], "accepted")
        self.assertEqual(yasa[0]["entrypoints"][0]["functionName"], "download")
        self.assertEqual(yasa[0]["sources"]["TaintSource"][0]["path"], "filename")
        self.assertEqual(yasa[0]["sinks"]["FuncCallTaintSink"][0]["args"], ["0"])

    def test_constant_sink_argument_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset = Path(tmp)
            (dataset / "app.py").write_text(
                "@app.get('/fixed')\n"
                "def fixed(value):\n"
                "    return open('/etc/app.conf')\n",
                encoding="utf-8",
            )
            index = index_endpoint_candidates(dataset)

        self.assertTrue(index["sinks"][0]["argument_is_constant"])


if __name__ == "__main__":
    unittest.main()
