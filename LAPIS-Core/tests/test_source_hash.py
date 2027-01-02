from pathlib import Path

from lapis.source_hash import source_file_sha256, source_sha256


def test_source_sha256_normalizes_common_line_endings():
    lf = b"alpha\nbeta\n"
    crlf = b"alpha\r\nbeta\r\n"
    cr = b"alpha\rbeta\r"

    assert source_sha256(lf) == source_sha256(crlf) == source_sha256(cr)


def test_source_file_sha256_is_checkout_independent(tmp_path: Path):
    lf_path = tmp_path / "lf.py"
    crlf_path = tmp_path / "crlf.py"
    lf_path.write_bytes(b"value = 1\n")
    crlf_path.write_bytes(b"value = 1\r\n")

    assert source_file_sha256(lf_path) == source_file_sha256(crlf_path)
