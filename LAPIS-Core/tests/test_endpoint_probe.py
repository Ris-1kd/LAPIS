import json
import tempfile
import unittest
from pathlib import Path

from lapis.endpoint_probe import probe_endpoint_rules


class EndpointProbeTests(unittest.TestCase):
    def test_distinguishes_static_rule_error_from_runtime_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dataset = root / "dataset"
            dataset.mkdir()
            (dataset / "api.py").write_text(
                "def handle(path):\n"
                "    return open(path)\n",
                encoding="utf-8",
            )
            valid = root / "valid.json"
            valid.write_text(json.dumps([{
                "entrypoints": [{"filePath": "/api.py", "functionName": "handle"}],
                "sources": {"TaintSource": [{"path": "path", "scopeFile": "/api.py", "scopeFunc": "handle"}]},
                "sinks": {"FuncCallTaintSink": [{"fsig": "open", "args": ["0"], "scopeFile": "/api.py", "scopeFunc": "handle"}]},
            }]))
            zero = root / "zero.json"
            zero.write_text(json.dumps({"entryPointCount": 0, "markedSourceCount": 0, "matchedSinkCount": 0}))
            valid_report = probe_endpoint_rules(dataset, valid, zero)
            invalid = root / "invalid.json"
            invalid.write_text(json.dumps([{
                "entrypoints": [{"filePath": "/missing.py", "functionName": "missing"}],
                "sources": {"TaintSource": [{"path": "path", "scopeFile": "/api.py", "scopeFunc": "handle"}]},
                "sinks": {"FuncCallTaintSink": [{"fsig": "open", "args": ["0"], "scopeFile": "/api.py", "scopeFunc": "handle"}]},
            }]))
            invalid_report = probe_endpoint_rules(dataset, invalid, zero)

        self.assertEqual(valid_report["role_states"]["entrypoints"], "runtime_unreached_or_unmatched")
        self.assertEqual(valid_report["role_states"]["sources"], "runtime_unreached_or_unmatched")
        self.assertEqual(valid_report["role_states"]["sinks"], "runtime_unreached_or_unmatched")
        self.assertEqual(invalid_report["role_states"]["entrypoints"], "rule_anchor_invalid")
