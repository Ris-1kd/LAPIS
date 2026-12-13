"""Auditable, label-free bundles for blind LAPIS synthesis experiments."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "lapis.blind_bundle.v1"
FORBIDDEN_KEYS = {
    "gap_type",
    "repair_branch",
    "declared_case_group",
    "declared_repair_branch",
    "expected_fix",
    "expected_edges",
    "known_breakpoint",
    "hidden_oracle",
    "oracle",
    "oracle_path",
}
FORBIDDEN_KEY_PREFIXES = ("expected_", "oracle_")
IDENTITY_KEYS = {"case_id", "project", "vulnerability", "category", "difficulty", "affected_version"}
LABEL_VALUE_PATTERN = re.compile(
    r"(?i)(connectivity[_ -]?gap|propagation[_ -]?gap|mixed[_ -]?case|no[_ -]?gap[_ -]?control|"
    r"ccec[_ -]?then[_ -]?ctpc|\bccec\b|\bctpc\b|缺失调用边|传播断链|混合断链)"
)


def _forbidden_key(key: str) -> bool:
    lowered = key.lower()
    return lowered in FORBIDDEN_KEYS or lowered.startswith(FORBIDDEN_KEY_PREFIXES)


def _load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sanitize(value: Any, removed: list[str], prefix: str = "") -> Any:
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else key
            if _forbidden_key(key) or key.lower() in IDENTITY_KEYS:
                removed.append(path)
                continue
            clean[key] = _sanitize(item, removed, path)
        return clean
    if isinstance(value, list):
        return [_sanitize(item, removed, f"{prefix}[{index}]") for index, item in enumerate(value)]
    if isinstance(value, str):
        return LABEL_VALUE_PATTERN.sub("<redacted-label>", value)
    return value


def _find_forbidden(value: Any, prefix: str = "") -> list[str]:
    findings: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else key
            if _forbidden_key(key) or key.lower() in IDENTITY_KEYS:
                findings.append(path)
            findings.extend(_find_forbidden(item, path))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            findings.extend(_find_forbidden(item, f"{prefix}[{index}]"))
    elif isinstance(value, str) and LABEL_VALUE_PATTERN.search(value):
        findings.append(prefix or "<root-string>")
    return findings


def build_blind_bundle(
    *,
    case_path: Path,
    evidence_path: Path,
    baseline_summary_path: Path,
    out_dir: Path,
    callgraph_path: Path | None = None,
) -> dict[str, Any]:
    """Create a label-free bundle without recording oracle-revealing source paths."""

    inputs_dir = out_dir / "inputs"
    inputs_dir.mkdir(parents=True, exist_ok=True)
    removed: dict[str, list[str]] = {}

    json_inputs: list[tuple[str, Path]] = [
        ("case.json", case_path),
        ("evidence.json", evidence_path),
        ("baseline_summary.json", baseline_summary_path),
    ]
    if callgraph_path:
        json_inputs.append(("callgraph.json", callgraph_path))

    for logical_name, source in json_inputs:
        removed_fields: list[str] = []
        clean = _sanitize(_load_json(source), removed_fields)
        _write_json(inputs_dir / logical_name, clean)
        removed[logical_name] = sorted(removed_fields)

    files = {
        str(path.relative_to(out_dir)): {"sha256": _sha256(path), "bytes": path.stat().st_size}
        for path in sorted(inputs_dir.iterdir())
        if path.is_file()
    }
    bundle_id = hashlib.sha256(
        "".join(f"{name}:{entry['sha256']}" for name, entry in sorted(files.items())).encode("utf-8")
    ).hexdigest()[:16]
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "bundle_id": bundle_id,
        "oracle_included": False,
        "forbidden_keys": sorted(FORBIDDEN_KEYS),
        "identity_keys": sorted(IDENTITY_KEYS),
        "label_values_redacted": True,
        "removed_fields": removed,
        "files": files,
    }
    _write_json(out_dir / "manifest.json", manifest)
    return manifest


def verify_blind_bundle(bundle_dir: Path) -> dict[str, Any]:
    """Verify hashes and reject forbidden label/oracle fields before synthesis."""

    manifest = _load_json(bundle_dir / "manifest.json")
    errors: list[str] = []
    if manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append("unsupported manifest schema")
    if manifest.get("oracle_included") is not False:
        errors.append("manifest does not assert oracle exclusion")
    for relative, metadata in (manifest.get("files") or {}).items():
        path = bundle_dir / relative
        if not path.is_file():
            errors.append(f"missing file: {relative}")
            continue
        if _sha256(path) != metadata.get("sha256"):
            errors.append(f"hash mismatch: {relative}")
        if path.suffix == ".json":
            for field in _find_forbidden(_load_json(path)):
                errors.append(f"forbidden field in {relative}: {field}")
    return {
        "schema_version": "lapis.blind_bundle_verification.v1",
        "bundle_id": manifest.get("bundle_id"),
        "status": "verified" if not errors else "rejected",
        "errors": errors,
    }
