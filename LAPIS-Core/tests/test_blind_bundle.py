import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from lapis.blind import build_blind_bundle, verify_blind_bundle


class BlindBundleTests(TestCase):
    def test_removes_labels_identity_and_oracle_fields_and_verifies_hashes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root / "case.json"
            evidence = root / "evidence.json"
            baseline = root / "baseline.json"
            case.write_text(
                json.dumps({
                    "case_id": "CVE-secret",
                    "project": "known-project",
                    "vulnerability": "known-answer",
                    "gap_type": "connectivity_gap",
                    "repair_branch": "ccec",
                    "category": "缺失调用边",
                    "dataset_dir": "benchmarks/connectivity_gap/source",
                }),
                encoding="utf-8",
            )
            evidence.write_text(
                json.dumps({
                    "source": {"file": "a.py"},
                    "oracle": {"should_report": True},
                    "expected_result": "finding",
                }),
                encoding="utf-8",
            )
            baseline.write_text(json.dumps({"findingCount": 0}), encoding="utf-8")

            manifest = build_blind_bundle(
                case_path=case,
                evidence_path=evidence,
                baseline_summary_path=baseline,
                out_dir=root / "bundle",
            )
            verification = verify_blind_bundle(root / "bundle")
            clean_case = json.loads((root / "bundle/inputs/case.json").read_text(encoding="utf-8"))

        self.assertEqual(verification["status"], "verified")
        self.assertFalse({"case_id", "project", "vulnerability", "gap_type", "repair_branch"} & clean_case.keys())
        self.assertNotIn("connectivity_gap", json.dumps(clean_case))
        self.assertNotIn("缺失调用边", json.dumps(clean_case, ensure_ascii=False))
        self.assertFalse(manifest["oracle_included"])
        self.assertIn("expected_result", manifest["removed_fields"]["evidence.json"])

    def test_rejects_tampered_bundle(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, value in (
                ("case.json", {}),
                ("evidence.json", {"source": {}}),
                ("baseline.json", {"findingCount": 0}),
            ):
                (root / name).write_text(json.dumps(value), encoding="utf-8")
            build_blind_bundle(
                case_path=root / "case.json",
                evidence_path=root / "evidence.json",
                baseline_summary_path=root / "baseline.json",
                out_dir=root / "bundle",
            )
            (root / "bundle/inputs/evidence.json").write_text(
                json.dumps({"repair_branch": "ccec"}), encoding="utf-8"
            )
            verification = verify_blind_bundle(root / "bundle")

        self.assertEqual(verification["status"], "rejected")
        self.assertTrue(any("hash mismatch" in item for item in verification["errors"]))
        self.assertTrue(any("forbidden field" in item for item in verification["errors"]))
