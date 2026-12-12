import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.cli import promote_benchmark_manifest


class BenchmarkPromotionTests(TestCase):
    def test_promoted_case_uses_portable_relative_paths(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            benchmark = root / "benchmarks" / "sample"
            source = benchmark / "source"
            rules = benchmark / "rules"
            source.mkdir(parents=True)
            rules.mkdir()
            (source / "sample.py").write_text("source = value\nsink(source)\n", encoding="utf-8")
            (rules / "final-sink-only.json").write_text(
                json.dumps([{"checkerIds": ["sample_checker"]}]), encoding="utf-8"
            )
            (benchmark / "manifest.json").write_text(
                json.dumps(
                    {
                        "case_id": "sample",
                        "project": "sample",
                        "gap_type": "connectivity_gap",
                        "repair_branch": "ccec",
                        "rule_file": "rules/final-sink-only.json",
                        "source": {"file": "source/sample.py", "line": 1},
                        "sink": {"file": "source/sample.py", "line": 2},
                    }
                ),
                encoding="utf-8",
            )
            case_dir = root / "cases" / "sample"

            case_path, checker_id = promote_benchmark_manifest(benchmark, case_dir)
            case = json.loads(case_path.read_text(encoding="utf-8"))

        self.assertEqual(checker_id, "sample_checker")
        self.assertFalse(Path(case["dataset_dir"]).is_absolute())
        self.assertFalse(Path(case["rule_file"]).is_absolute())
        self.assertFalse(Path(case["promotion"]["benchmark_dir"]).is_absolute())
        self.assertEqual((case_dir / case["dataset_dir"]).resolve(), source.resolve())

    def test_promoted_case_supports_separate_poc_and_source_directories(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            benchmark = root / "benchmarks" / "sample"
            source = benchmark / "source"
            poc = benchmark / "poc"
            rules = benchmark / "rules"
            source.mkdir(parents=True)
            poc.mkdir()
            rules.mkdir()
            (source / "library.py").write_text("def send(value):\n    sink(value)\n", encoding="utf-8")
            (poc / "driver.py").write_text("def entry():\n    return source()\n", encoding="utf-8")
            (rules / "final-sink-only.json").write_text(
                json.dumps([{"checkerIds": ["sample_checker"]}]), encoding="utf-8"
            )
            (benchmark / "manifest.json").write_text(
                json.dumps(
                    {
                        "case_id": "sample",
                        "project": "sample",
                        "gap_type": "propagation_gap",
                        "repair_branch": "ctpc",
                        "source_dir": "source",
                        "poc_dir": "poc",
                        "rule_file": "rules/final-sink-only.json",
                        "entrypoint": {"file": "poc/driver.py", "function": "entry"},
                        "source": {"file": "poc/driver.py", "line": 2},
                        "sink": {"file": "source/library.py", "line": 2},
                    }
                ),
                encoding="utf-8",
            )
            case_dir = root / "cases" / "sample"

            case_path, checker_id = promote_benchmark_manifest(benchmark, case_dir)
            case = json.loads(case_path.read_text(encoding="utf-8"))

        self.assertEqual(checker_id, "sample_checker")
        self.assertEqual((case_dir / case["dataset_dir"]).resolve(), benchmark.resolve())
        self.assertEqual(case["source"]["file"], "poc/driver.py")
        self.assertEqual(case["source"]["function"], "entry")
        self.assertEqual(case["sink"]["file"], "source/library.py")
        self.assertEqual(case["sink"]["function"], "send")
        self.assertEqual(case["analysis_scope"]["functions_of_interest"], ["entry", "send"])
        self.assertEqual(case["source"]["expr"], "return source()")
        self.assertEqual(case["sink"]["expr"], "sink(value)")
