import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lapis import model_experiment
from lapis.rule_knowledge import bundle


class RuleKnowledgeTests(unittest.TestCase):
    def test_generator_receives_and_records_shared_context(self):
        config = SimpleNamespace(model="test")
        responses = [dict(entry="render", source="value", sink="sink"), dict(a="positive", b="negative")]
        with tempfile.TemporaryDirectory() as tmp, patch.object(model_experiment, "chat_json", side_effect=responses) as chat:
            output = Path(tmp) / "run"
            model_experiment.run(output, config, config)
            generated = json.loads((output / "generated_rule.json").read_text())
            prompt = chat.call_args_list[0][0][0]
            payload = json.loads(prompt.split(model_experiment.GENERATOR + "\n", 1)[1])
            self.assertEqual(set(payload), {"snippet", "background"})
            self.assertEqual(payload["background"], bundle())
            self.assertEqual({c["id"] for c in payload["background"]["cards"]},
                             {"cwe-context", "framework-entry", "yasa-endpoints"})
            self.assertEqual(generated["knowledge_sha256"], payload["background"]["sha256"])
            self.assertEqual(generated["prompt"], prompt)
            self.assertNotIn("CVE-", prompt.upper())
