import importlib.util
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "verify_closed_loop_replay.py"
SPEC = importlib.util.spec_from_file_location("verify_closed_loop_replay", SCRIPT)
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class FrozenReplayLineEndingTests(unittest.TestCase):
    def test_text_artifact_hash_normalizes_line_endings(self):
        self.assertEqual(
            VERIFY._artifact_sha256(b"alpha\nbeta\n", "case.json"),
            VERIFY._artifact_sha256(b"alpha\r\nbeta\r\n", "case.json"),
        )

    def test_binary_artifact_hash_preserves_bytes(self):
        self.assertNotEqual(
            VERIFY._artifact_sha256(b"\x00alpha\nbeta"),
            VERIFY._artifact_sha256(b"\x00alpha\r\nbeta"),
        )

    def test_lone_carriage_return_remains_semantic_text(self):
        self.assertNotEqual(
            VERIFY._artifact_sha256(b"left\rright", "request.http"),
            VERIFY._artifact_sha256(b"left\nright", "request.http"),
        )
    def test_case_input_fingerprint_preserves_http_framing_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            case_root = bundle / "cases" / "example"
            case_root.mkdir(parents=True)
            case_path = case_root / "case.inference.json"
            case_path.write_text("{}\n", encoding="utf-8")
            fixture = case_root / "dataset" / "request.http"
            fixture.parent.mkdir()
            fixture.write_bytes(b"Header: value\r\n\r\n")
            old_bundle = VERIFY.BUNDLE
            try:
                VERIFY.BUNDLE = bundle
                case = {"portable_case": "cases/example/case.inference.json"}
                crlf_fingerprint = VERIFY._case_input_fingerprint(case)
                fixture.write_bytes(b"Header: value\n\n")
                lf_fingerprint = VERIFY._case_input_fingerprint(case)
            finally:
                VERIFY.BUNDLE = old_bundle

        self.assertNotEqual(crlf_fingerprint, lf_fingerprint)

    def test_case_input_fingerprint_ignores_checkout_line_endings(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            case_root = bundle / "cases" / "example"
            case_root.mkdir(parents=True)
            case_path = case_root / "case.inference.json"
            case_path.write_text("{}\n", encoding="utf-8")
            note = case_root / "dataset" / "note.txt"
            note.parent.mkdir()
            note.write_bytes(b"first\nsecond\n")
            old_bundle = VERIFY.BUNDLE
            try:
                VERIFY.BUNDLE = bundle
                case = {"portable_case": "cases/example/case.inference.json"}
                lf_fingerprint = VERIFY._case_input_fingerprint(case)
                note.write_bytes(b"first\r\nsecond\r\n")
                crlf_fingerprint = VERIFY._case_input_fingerprint(case)
            finally:
                VERIFY.BUNDLE = old_bundle

        self.assertEqual(lf_fingerprint, crlf_fingerprint)


if __name__ == "__main__":
    unittest.main()




