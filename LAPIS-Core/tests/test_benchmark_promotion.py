import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.cli import promote_benchmark_manifest


class BenchmarkPromotionTests(TestCase):
    def test_promoted_rule_enriches_class_method_entrypoint(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            benchmark = root / "benchmarks" / "sample"
            source = benchmark / "source"
            rules = benchmark / "rules"
            source.mkdir(parents=True)
            rules.mkdir()
            (source / "service.py").write_text(
                "class Handler:\n"
                "    def run(self, value):\n"
                "        return open(value)\n",
                encoding="utf-8",
            )
            (rules / "final-sink-only.json").write_text(json.dumps([{
                "checkerIds": ["taint_flow_python_input_inner"],
                "entrypoints": [{"filePath": "/service.py", "functionName": "run"}],
            }]), encoding="utf-8")
            (benchmark / "manifest.json").write_text(json.dumps({
                "case_id": "sample", "project": "sample", "gap_type": "connectivity_gap",
                "repair_branch": "ccec", "rule_file": "rules/final-sink-only.json",
                "source": {"file": "source/service.py", "line": 2},
                "sink": {"file": "source/service.py", "line": 3},
            }), encoding="utf-8")
            case_path, _ = promote_benchmark_manifest(benchmark, root / "cases" / "sample")
            case = json.loads(case_path.read_text())
            enriched = json.loads((case_path.parent / case["rule_file"]).read_text())

        entry = enriched[0]["entrypoints"][0]
        self.assertEqual(entry["funcReceiverType"], "Handler")
        self.assertEqual(entry["funcLocStart"], 2)
        self.assertEqual(entry["funcLocEnd"], 3)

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

            legacy_dataset = case_dir / "dataset"
            legacy_dataset.mkdir(parents=True)
            (legacy_dataset / "sample.py").symlink_to(source / "sample.py")
            (source / "pkg").mkdir()
            (source / "pkg/helper.py").write_text("value = 1")
            (legacy_dataset / "pkg").symlink_to(source / "pkg", target_is_directory=True)
            case_path, checker_id = promote_benchmark_manifest(benchmark, case_dir)
            case = json.loads(case_path.read_text(encoding="utf-8"))
            staged = (case_dir / case["dataset_dir"]).resolve()
            for relative in ("sample.py", "pkg/helper.py"):
                self.assertEqual((staged / relative).resolve(), staged / relative)
            self.assertEqual(staged.name, "dataset")
            self.assertEqual((staged / "sample.py").read_text(encoding="utf-8"), "source = value\nsink(source)\n")

        self.assertEqual(checker_id, "sample_checker")
        self.assertFalse(Path(case["dataset_dir"]).is_absolute())
        self.assertFalse(Path(case["rule_file"]).is_absolute())
        self.assertFalse(Path(case["promotion"]["benchmark_dir"]).is_absolute())

    def test_nested_dataset_keeps_one_driver_and_exact_anchor_paths(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            benchmark = root / "sample"
            dataset = benchmark / "dataset"
            for folder in ("source", "poc", "other"):
                (dataset / folder).mkdir(parents=True)
            (dataset / "source/service.py").write_text("display(value)\n")
            (dataset / "other/service.py").write_text("unrelated()\n")
            (dataset / "helper.py").write_text("value = 1\n")
            (dataset / "poc/driver.py").write_text("def run():\n    return 1\n")
            (benchmark / "rules.json").write_text(json.dumps([{
                "checkerIds": ["sample_checker"],
                "entrypoints": [{"filePath": "/poc/driver.py", "functionName": "run"}],
            }]))
            for prefix in ("", "dataset/"):
                with self.subTest(prefix=prefix):
                    manifest = {
                        "case_id": "sample", "project": "sample", "gap_type": "connectivity_gap",
                        "repair_branch": "ccec", "rule_file": "rules.json",
                        "source_dir": "dataset", "poc_dir": "dataset/poc",
                        "source": {"file": prefix + "poc/driver.py", "line": 1},
                        "sink": {"file": prefix + "source/service.py", "line": 1},
                    }
                    (benchmark / "manifest.json").write_text(json.dumps(manifest))
                    path, _ = promote_benchmark_manifest(benchmark, root / "promoted")
                    case = json.loads(path.read_text())
                    staged = path.parent / case["dataset_dir"]
                    self.assertEqual(case["source"]["file"], "poc/driver.py")
                    self.assertEqual(case["sink"]["file"], "source/service.py")
                    self.assertEqual(case["sink"]["expr"], "display(value)")
                    self.assertEqual(list(staged.rglob("driver.py")), [staged / "poc/driver.py"])
                    self.assertTrue((staged / "helper.py").is_file())
                    rules = json.loads((path.parent / case["rule_file"]).read_text())
                    entry = rules[0]["entrypoints"][0]
                    self.assertEqual(entry["funcLocStart"], 1)
                    self.assertEqual(staged / entry["filePath"].lstrip("/"), staged / case["source"]["file"])
