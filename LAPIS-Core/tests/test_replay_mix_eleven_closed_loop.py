import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "tools"
    / "replay_mix_eleven_closed_loop.py"
)
SPEC = importlib.util.spec_from_file_location("replay_mix_eleven_closed_loop", SCRIPT)
REPLAY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPLAY)


class ReplaySeedPathTests(unittest.TestCase):
    def _prepare(self, source_origin):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        dataset = root / "materialized"
        source_file = dataset / "skops" / "io" / "_persist.py"
        source_file.parent.mkdir(parents=True)
        source_file.write_text("schema = 'fixture'\n", encoding="utf-8")
        seed = root / "seed.json"
        seed.write_text(
            json.dumps({"dataset_dir": "dataset", "source_origin": {"file": source_origin}}),
            encoding="utf-8",
        )
        output = root / "prepared.json"
        return dataset, source_file, seed, output

    def test_rebases_legacy_absolute_source_path_to_materialized_snapshot(self):
        dataset, source_file, seed, output = self._prepare(
            "/previous/LAPIS-12.27/LAPIS-Experiments/benchmarks/"
            "mixed_case/cve-example/source/skops/io/_persist.py"
        )

        REPLAY._prepare_seed_contract(seed, seed, dataset, output)

        prepared = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(
            Path(prepared["source_origin"]["file"]).resolve(),
            source_file.resolve(),
        )

    def test_rebases_legacy_windows_absolute_source_path(self):
        source_origin = (
            "C:/old-worktree/LAPIS-12.27/LAPIS-Experiments/benchmarks/"
            "mixed_case/cve-example/source/skops/io/_persist.py"
        )

        self.assertEqual(
            REPLAY._dataset_relative(source_origin),
            "skops/io/_persist.py",
        )

    def test_rejects_source_origin_that_escapes_materialized_snapshot(self):
        dataset, _, seed, output = self._prepare("../../outside.py")

        with self.assertRaisesRegex(ValueError, "escapes its dataset snapshot"):
            REPLAY._prepare_seed_contract(seed, seed, dataset, output)



class ReplayDatasetSnapshotTests(unittest.TestCase):
    def _case_fixture(self, root):
        case_root = root / "reports" / "cases" / "example"
        snapshot = case_root / "dataset"
        snapshot.mkdir(parents=True)
        (snapshot / "module.py").write_text("snapshot = True\n", encoding="utf-8")
        benchmark_case = root / "LAPIS-Experiments" / "benchmarks" / "mixed_case" / "example"
        source = benchmark_case / "source"
        source.mkdir(parents=True)
        (source / "manifest.json").write_text("benchmark = True\n", encoding="utf-8")
        (benchmark_case / "manifest.json").write_text(
            json.dumps({"source_dir": "source"}), encoding="utf-8"
        )
        case = {
            "case_id": "example",
            "benchmark_case_dir": "LAPIS-Experiments/benchmarks/mixed_case/example",
            "dataset_snapshot_dir": "dataset",
            "dataset_fingerprint_sha256": REPLAY._dataset_fingerprint(snapshot),
        }
        return case, case_root, snapshot

    def test_uses_pinned_dataset_snapshot_instead_of_current_benchmark(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case, case_root, snapshot = self._case_fixture(root)
            original_root = REPLAY.ROOT
            try:
                REPLAY.ROOT = root
                output = REPLAY._materialize_dataset(case, case_root, root / "out")
            finally:
                REPLAY.ROOT = original_root

            self.assertEqual(
                (output / "module.py").read_text(encoding="utf-8"),
                (snapshot / "module.py").read_text(encoding="utf-8"),
            )
            self.assertFalse((output / "manifest.json").exists())

    def test_dataset_fingerprint_preserves_http_framing_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = root / "request.http"
            fixture.write_bytes(b"Header: value\r\n\r\n")
            crlf_fingerprint = REPLAY._dataset_fingerprint(root)
            fixture.write_bytes(b"Header: value\n\n")
            lf_fingerprint = REPLAY._dataset_fingerprint(root)

        self.assertNotEqual(crlf_fingerprint, lf_fingerprint)
    def test_rejects_pinned_snapshot_that_escapes_case_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case, case_root, _ = self._case_fixture(root)
            case["dataset_snapshot_dir"] = "../outside"
            original_root = REPLAY.ROOT
            try:
                REPLAY.ROOT = root
                with self.assertRaisesRegex(ValueError, "dataset snapshot is missing or unsafe"):
                    REPLAY._materialize_dataset(case, case_root, root / "out")
            finally:
                REPLAY.ROOT = original_root


class ReplayStaticDataflowProofTests(unittest.TestCase):
    def test_copies_reviewed_static_proof_beside_prepared_case(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case_root = root / "case"
            proof_source = case_root / "evidence" / "path-proof.json"
            proof_source.parent.mkdir(parents=True)
            proof_source.write_text('{"path_edges": []}\n', encoding="utf-8")
            prepared_root = root / "prepared"
            case_input = {"static_dataflow_proof": "evidence/path-proof.json"}

            copied = REPLAY._prepare_static_dataflow_proof(
                case_input, case_root, prepared_root
            )

            self.assertEqual(copied, prepared_root / "evidence" / "path-proof.json")
            self.assertEqual(copied.read_bytes(), proof_source.read_bytes())
            self.assertEqual(case_input["static_dataflow_proof"], "evidence/path-proof.json")

    def test_rejects_static_proof_path_that_escapes_case_bundle(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case_root = root / "case"
            case_root.mkdir()
            case_input = {"static_dataflow_proof": "../outside.json"}

            with self.assertRaisesRegex(ValueError, "escapes its case bundle"):
                REPLAY._prepare_static_dataflow_proof(
                    case_input, case_root, root / "prepared"
                )


if __name__ == "__main__":
    unittest.main()


