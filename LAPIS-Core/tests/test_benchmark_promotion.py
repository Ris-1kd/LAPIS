import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.cli import promote_benchmark_manifest


class BenchmarkPromotionTests(TestCase):
    def test_committed_cases_do_not_use_legacy_workspace_paths(self) -> None:
        project_root = Path(__file__).resolve().parents[2]
        cases_root = project_root / "LAPIS-Experiments" / "cases"
        legacy = "/home/ubuntu/llm-yasa-repair/LAPIS/"
        offenders = [
            str(path.relative_to(project_root))
            for path in cases_root.rglob("case.json")
            if legacy in path.read_text(encoding="utf-8")
        ]
        self.assertEqual(offenders, [])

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
            staged = (case_dir / case["dataset_dir"]).resolve()
            self.assertEqual(staged.name, "dataset")
            self.assertEqual((staged / "sample.py").read_text(encoding="utf-8"), "source = value\nsink(source)\n")

        self.assertEqual(checker_id, "sample_checker")
        self.assertFalse(Path(case["dataset_dir"]).is_absolute())
        self.assertFalse(Path(case["rule_file"]).is_absolute())
        self.assertFalse(Path(case["promotion"]["benchmark_dir"]).is_absolute())

    def test_manifest_dataset_poc_dir_is_normalized_when_promoted(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            benchmark = root / "benchmarks" / "nested"
            source = benchmark / "dataset" / "source"
            poc = benchmark / "dataset" / "poc"
            rules = benchmark / "rules"
            source.mkdir(parents=True)
            poc.mkdir(parents=True)
            rules.mkdir()
            (source / "lib.py").write_text("def sink(value):\n    return value\n", encoding="utf-8")
            (poc / "driver.py").write_text("def source():\n    return 'x'\n", encoding="utf-8")
            (rules / "rule.json").write_text(json.dumps([{"checkerIds": ["test"]}]), encoding="utf-8")
            manifest = {
                "case_id": "nested", "project": "nested", "gap_type": "connectivity_gap",
                "repair_branch": "ccec", "source_dir": "dataset/source", "poc_dir": "dataset/poc",
                "rule_file": "rules/rule.json",
                "source": {"file": "poc/driver.py", "line": 2},
                "sink": {"file": "source/lib.py", "line": 2},
                "entrypoint": {"file": "poc/driver.py", "function": "source"},
            }
            (benchmark / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            case_dir = root / "cases" / "nested"
            case_path, _ = promote_benchmark_manifest(benchmark, case_dir)
            case = json.loads(case_path.read_text(encoding="utf-8"))
            staged = case_dir / case["dataset_dir"]
            self.assertEqual(case["source"]["file"], "poc/driver.py")
            self.assertTrue((staged / "poc/driver.py").is_file())
            self.assertTrue((staged / "lib.py").is_file())
