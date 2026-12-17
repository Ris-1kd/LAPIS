import json
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from lapis.evaluation import evaluate_frozen_result, _chain_item_matches


class FrozenEvaluationTests(TestCase):
    def test_path_match_requires_complete_single_ordered_path(self) -> None:
        source, sink = ("package/input.py", 10), ("package/output.py", 20)
        scenarios = [
            ([[source], [sink]], False),
            ([[sink, source]], False),
            ([[sink], [source, sink]], True),
        ]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            inference = root / "inference.json"
            oracle = root / "oracle.json"
            inference.write_text(json.dumps({
                "schema_version": "lapis.blind_inference.v1",
                "oracle_accessed": False,
                "inference_result": {"final_result": "finding"},
            }), encoding="utf-8")
            inference.with_suffix(".sha256").write_text(
                hashlib.sha256(inference.read_bytes()).hexdigest(), encoding="utf-8")
            oracle.write_text(json.dumps({
                "expected_result": "finding",
                "source_to_sink_chain": [
                    {"file": source[0], "line": source[1]},
                    {"file": sink[0], "line": sink[1]},
                ],
            }), encoding="utf-8")
            for paths, expected in scenarios:
                with self.subTest(paths=paths), patch(
                        "lapis.evaluation._inferred_paths", return_value=paths):
                    result = evaluate_frozen_result(inference, oracle, root / "evaluation.json")
                    self.assertEqual(result["checks"]["source_to_sink_chain_match"], expected)

    def test_filename_matching_respects_path_components(self) -> None:
        self.assertFalse(_chain_item_matches(("", None), ("file.py", 1)))
        self.assertFalse(_chain_item_matches(("file.py", 1), ("otherfile.py", 1)))
        self.assertTrue(_chain_item_matches(("file.py", 1), ("package/file.py", 1)))

    def test_staged_ccec_then_ctpc_route_is_evaluated_as_mixed(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            inference = root / "inference.json"
            oracle = root / "oracle.json"
            inference.write_text(json.dumps({
                "schema_version": "lapis.blind_inference.v1",
                "oracle_accessed": False,
                "inference_result": {
                    "predicted_gap_type": "connectivity_gap",
                    "executed_repair_order": ["ccec", "ctpc"],
                    "final_diagnosis": "propagation_gap",
                    "final_result": "finding",
                },
            }), encoding="utf-8")
            inference.with_suffix(".sha256").write_text(
                hashlib.sha256(inference.read_bytes()).hexdigest() + "  inference.json\n",
                encoding="utf-8",
            )
            oracle.write_text(json.dumps({
                "expected_gap_type": "mixed_case",
                "expected_repair_order": ["ccec", "ctpc"],
                "expected_result": "finding",
            }), encoding="utf-8")
            report = evaluate_frozen_result(inference, oracle, root / "evaluation.json")

        self.assertTrue(report["accepted"])
        self.assertEqual(report["predicted"]["gap_type"], "connectivity_gap")
        self.assertEqual(report["predicted"]["effective_gap_type"], "mixed_case")

    def test_compares_only_after_inference_is_frozen(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            inference = root / "inference.json"
            oracle = root / "oracle.json"
            inference.write_text(json.dumps({
                "schema_version": "lapis.blind_inference.v1",
                "oracle_accessed": False,
                "inference_result": {
                "predicted_gap_type": "connectivity_gap",
                "selected_repair_order": ["ccec"],
                "final_result": "finding",
            }}), encoding="utf-8")
            inference.with_suffix(".sha256").write_text(
                hashlib.sha256(inference.read_bytes()).hexdigest() + "  inference.json\n",
                encoding="utf-8",
            )
            oracle.write_text(json.dumps({"classification": {
                "expected_gap_type": "connectivity_gap",
                "expected_repair_order": ["ccec"],
            }, "expected_result": "finding"}), encoding="utf-8")
            report = evaluate_frozen_result(inference, oracle, root / "evaluation.json")

        self.assertTrue(report["accepted"])
        self.assertEqual(len(report["inference_sha256"]), 64)
        self.assertEqual(report["checks"]["gap_type_match"], True)
        self.assertTrue(report["checks"]["freeze_verified"])

    def test_rejects_missing_or_tampered_freeze_digest(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            inference = root / "inference.json"
            oracle = root / "oracle.json"
            inference.write_text(json.dumps({
                "schema_version": "lapis.blind_inference.v1",
                "oracle_accessed": False,
                "inference_result": {"final_result": "finding"},
            }), encoding="utf-8")
            oracle.write_text(json.dumps({"expected_result": "finding"}), encoding="utf-8")

            missing = evaluate_frozen_result(inference, oracle, root / "missing.json")
            self.assertFalse(missing["accepted"])
            self.assertEqual(missing["freeze"]["error"], "missing inference freeze digest")

            inference.with_suffix(".sha256").write_text("0" * 64 + "  inference.json\n", encoding="utf-8")
            tampered = evaluate_frozen_result(inference, oracle, root / "tampered.json")
            self.assertFalse(tampered["accepted"])
            self.assertFalse(tampered["checks"]["freeze_verified"])
