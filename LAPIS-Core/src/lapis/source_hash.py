"""Platform-stable hashes for Python source content."""

from __future__ import annotations

import hashlib
from pathlib import Path


def normalize_source_bytes(content: bytes) -> bytes:
    """Normalize text line endings so source identities survive checkout settings."""
    return content.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def source_sha256(content: bytes) -> str:
    """Hash source text after normalizing CRLF, CR, and LF line endings."""
    return hashlib.sha256(normalize_source_bytes(content)).hexdigest()


def source_file_sha256(path: Path) -> str:
    """Hash a source file independent of the checkout line-ending convention."""
    return source_sha256(Path(path).read_bytes())
