import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.trace_validation import validate_finding_trace


class TraceValidationTests(TestCase):
    def test_accepts_adjacent_executable_source_anchor(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "loader.py").write_text("def load(file):\n    value = file\n    sink(value)\n", encoding="utf-8")
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///loader.py"}, "region": {"startLine": 2}}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///loader.py"}, "region": {"startLine": 3}}}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")
            report = validate_finding_trace(
                sarif,
                root,
                expected_source={"file": "loader.py", "line": 1, "symbol": "file", "expr": "def load("},
                expected_sink={"file": "loader.py", "line": 3, "callee": "sink", "expr": "sink(value)"},
            )
        self.assertTrue(report["accepted"])
        self.assertTrue(report["findings"][0]["expected_source_present"])

    def test_accepts_existing_source_to_sink_locations(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.py").write_text("source()\nsink(value)\n", encoding="utf-8")
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 1}}, "message": {"text": "SOURCE"}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///case.py"}, "region": {"startLine": 2}}, "message": {"text": "SINK"}}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")
            report = validate_finding_trace(
                sarif,
                root,
                expected_source={"file": "case.py", "line": 1},
                expected_sink={"file": "case.py", "line": 2, "callee": "sink"},
            )

        self.assertTrue(report["accepted"])

    def test_matches_case_endpoints_across_source_and_poc_roots(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "poc").mkdir()
            (root / "source").mkdir()
            (root / "poc" / "driver.py").write_text("value = source()\n", encoding="utf-8")
            (root / "source" / "lib.py").write_text("sink(value)\n", encoding="utf-8")
            locations = [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///driver.py"}, "region": {"startLine": 1}}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///lib.py"}, "region": {"startLine": 1}}}},
            ]
            sarif = root / "report.sarif"
            sarif.write_text(json.dumps({"runs": [{"results": [{"codeFlows": [{"threadFlows": [{"locations": locations}]}]}]}]}), encoding="utf-8")

            report = validate_finding_trace(
                sarif,
                root,
                expected_source={"file": "driver.py", "line": 1},
                expected_sink={"file": "lib.py", "line": 1},
            )

        self.assertTrue(report["accepted"])
        self.assertTrue(report["findings"][0]["expected_source_present"])
        self.assertTrue(report["findings"][0]["expected_sink_present"])
