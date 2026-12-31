#!/usr/bin/env python3
"""Verify a frozen closed-loop replay bundle without invoking an LLM."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "LAPIS-Experiments/reports/mix-closed-loop-four-replay-2026-12-27"
MANIFEST = BUNDLE / "manifest.json"
CHECKSUMS = BUNDLE / "SHA256SUMS"


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _safe_bundle_path(relative: str) -> Path:
    candidate = (BUNDLE / relative).resolve()
    if candidate != BUNDLE and BUNDLE not in candidate.parents:
        raise ValueError(f"path escapes bundle: {relative}")
    return candidate


def _normalized_artifact_bytes(data: bytes, path_hint: str = "") -> bytes:
    """Normalize checkout newlines for source/report text, preserving data fixtures."""
    name = Path(path_hint).name.lower()
    suffix = Path(path_hint).suffix.lower()
    line_ending_sensitive_suffixes = {".http"}
    if suffix in line_ending_sensitive_suffixes:
        return data
    text_names = {
        ".dockerignore", ".gitignore", ".trivyignore", ".zarray", ".zattrs",
        ".zgroup", "dockerfile", "license", "makefile", "manifest.in",
        "messages.po", "not-zip-safe", "pkg-info",
    }
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data
    if "\x00" in text:
        return data
    if not suffix and name not in text_names:
        return data
    return text.replace("\r\n", "\n").encode("utf-8")


def _artifact_sha256(data: bytes, path_hint: str = "") -> str:
    return hashlib.sha256(_normalized_artifact_bytes(data, path_hint)).hexdigest()


def _artifact_hash_matches(data: bytes, expected: str, path_hint: str = "") -> bool:
    raw_hash = hashlib.sha256(data).hexdigest()
    return raw_hash == expected or _artifact_sha256(data, path_hint) == expected


def _case_input_fingerprint(case: dict[str, Any]) -> str:
    """Hash every portable input so a cached success cannot cross source changes."""
    case_path = _safe_bundle_path(str(case["portable_case"]))
    case_root = case_path.parent.parent
    digest = hashlib.sha256()
    for path in sorted(
        item for item in case_root.rglob("*")
        if item.is_file() and item.suffix != ".pyc" and "__pycache__" not in item.parts
    ):
        relative = path.relative_to(case_root).as_posix().encode("utf-8")
        content = _normalized_artifact_bytes(path.read_bytes(), path.name)
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


def _verify_checksums() -> list[str]:
    failures: list[str] = []
    listed: set[str] = set()
    for line in CHECKSUMS.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected, relative = line.split("  ", 1)
        listed.add(relative)
        path = _safe_bundle_path(relative)
        if not path.is_file():
            failures.append(f"missing artifact: {relative}")
            continue
        if not _artifact_hash_matches(path.read_bytes(), expected, path.name):
            failures.append(f"SHA-256 mismatch: {relative}")
    packaged = {
        path.relative_to(BUNDLE).as_posix()
        for area in ("archives", "cases", "evidence", "provenance")
        for path in (BUNDLE / area).rglob("*")
        if path.is_file() and path.suffix != ".pyc" and "__pycache__" not in path.parts
    }
    runtime_requirements = BUNDLE / "runtime-requirements.txt"
    if runtime_requirements.is_file():
        packaged.add(runtime_requirements.relative_to(BUNDLE).as_posix())
    manifest_path = BUNDLE / "manifest.json"
    if manifest_path.is_file():
        packaged.add(manifest_path.relative_to(BUNDLE).as_posix())
    for relative in sorted(packaged - listed):
        failures.append(f"artifact missing from SHA256SUMS: {relative}")
    return failures


def _verify_proof(case: dict[str, Any]) -> str | None:
    path = _safe_bundle_path(case["proof"])
    if not path.is_file():
        return f"missing proof: {case['proof']}"
    proof = _read_json(path)
    kind = case["proof_kind"]
    if kind in {"full_gate", "closure"}:
        if proof.get("accepted") is not True:
            return f"{case['case_id']}: proof is not accepted"
        if proof.get("failures") != []:
            return f"{case['case_id']}: proof has failures"
        checks = proof.get("checks")
        if not isinstance(checks, dict) or not checks or not all(v is True for v in checks.values()):
            return f"{case['case_id']}: closure checks are not all true"
    elif kind == "trace_validation":
        if proof.get("accepted") is not True:
            return f"{case['case_id']}: trace validation is not accepted"
        scan_path = path.parent / "scan_summary.json"
        scan = _read_json(scan_path)
        if not isinstance(scan.get("findingCount"), int) or scan["findingCount"] < 1:
            return f"{case['case_id']}: archived final scan is not a finding"
    elif kind == "full_e2e":
        report = _read_json(path)
        closure = report.get("closure_validation") or {}
        if closure.get("accepted") is not True or closure.get("failures") != []:
            return f"{case['case_id']}: archived full E2E closure is not accepted"
        result = (report.get("inference_result") or {}).get("final_result")
        if result != "finding":
            return f"{case['case_id']}: archived full E2E report is not a finding"
    else:
        return f"{case['case_id']}: unknown proof kind {kind!r}"
    return None


def _verify_source_summary(case: dict[str, Any]) -> str | None:
    summary_path = _safe_bundle_path(case["source_summary"])
    if not summary_path.is_file():
        return f"{case['case_id']}: missing source summary"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    rows = summary if isinstance(summary, list) else summary.get("cases", [])
    if not isinstance(rows, list):
        return f"{case['case_id']}: invalid source summary format"
    row = next((item for item in rows if item.get("case_id") == case["case_id"]), None)
    if row is None or row.get("accepted", row.get("closure_accepted")) is not True:
        return f"{case['case_id']}: source summary does not record an accepted result"
    return None


def _verify_portable_case(case: dict[str, Any]) -> str | None:
    case_path = _safe_bundle_path(case["portable_case"])
    if not case_path.is_file():
        return f"{case['case_id']}: missing portable case input"
    data = _read_json(case_path)
    for key in ("dataset_dir", "rule_file", "baseline_summary"):
        value = data.get(key)
        if not isinstance(value, str) or Path(value).is_absolute():
            return f"{case['case_id']}: {key} is not a portable relative path"
        if not (case_path.parent / value).resolve().is_file() and key != "dataset_dir":
            return f"{case['case_id']}: missing {key} artifact"
    dataset = (case_path.parent / data["dataset_dir"]).resolve()
    if not dataset.is_dir():
        return f"{case['case_id']}: missing dataset snapshot"
    runtime_invocation = data.get("runtime_probe_invocation") or {}
    if runtime_invocation:
        probe_dataset = runtime_invocation.get("dataset_dir")
        if not isinstance(probe_dataset, str) or Path(probe_dataset).is_absolute():
            return f"{case['case_id']}: runtime probe dataset path is not portable"
        if not (case_path.parent / probe_dataset).resolve().is_dir():
            return f"{case['case_id']}: missing runtime probe dataset snapshot"
        if any(Path(str(arg)).is_absolute() for arg in runtime_invocation.get("entrypoint_args", [])):
            return f"{case['case_id']}: runtime probe has an absolute entrypoint argument"
    for endpoint in (data.get("source") or {}, data.get("sink") or {}):
        relative = endpoint.get("file")
        if not relative or not (dataset / relative).is_file():
            return f"{case['case_id']}: missing endpoint source file {relative!r}"
    return None


def _verify_archive(case: dict[str, Any]) -> str | None:
    root = _safe_bundle_path(case["archive_root"])
    if not root.is_dir():
        return f"{case['case_id']}: missing archived run directory"
    for relative in case.get("archive_required_files", []):
        if not _safe_bundle_path(str(Path(case["archive_root"]) / relative)).is_file():
            return f"{case['case_id']}: missing archived evidence {relative}"
    full_loop = case.get("full_loop_archive")
    if full_loop:
        full_loop_root = _safe_bundle_path(full_loop)
        report_path = full_loop_root / "end_to_end_report.json"
        if not report_path.is_file():
            return f"{case['case_id']}: missing full E2E report archive"
        report = _read_json(report_path)
        closure = report.get("closure_validation") or {}
        if closure.get("accepted") is not True or closure.get("failures") != []:
            return f"{case['case_id']}: archived full E2E report is not accepted"
        checks = closure.get("checks")
        if not isinstance(checks, dict) or not checks or not all(value is True for value in checks.values()):
            return f"{case['case_id']}: archived E2E checks are not all true"
        for relative in case.get("full_loop_required_files", []):
            if not (full_loop_root / relative).is_file():
                return f"{case['case_id']}: missing full-loop evidence {relative}"
    final_scan = _read_json(_safe_bundle_path(case["final_scan"]))
    if not isinstance(final_scan.get("findingCount"), int) or final_scan["findingCount"] < 1:
        return f"{case['case_id']}: archived final scan has no finding"
    return None


def main() -> int:
    manifest = _read_json(MANIFEST)
    cases = manifest.get("cases")
    if not isinstance(cases, list):
        print("invalid bundle: cases must be a list", file=sys.stderr)
        return 2

    failures = _verify_checksums()
    for case in cases:
        if case.get("accepted") is not True:
            failures.append(f"{case.get('case_id', '<unknown>')}: manifest does not mark case accepted")
            continue
        error = _verify_source_summary(case)
        if error:
            failures.append(error)
        error = _verify_portable_case(case)
        if error:
            failures.append(error)
        expected_fingerprint = case.get("input_fingerprint")
        if expected_fingerprint and expected_fingerprint != _case_input_fingerprint(case):
            failures.append(f"{case.get('case_id', '<unknown>')}: portable input fingerprint changed")
        error = _verify_archive(case)
        if error:
            failures.append(error)
        error = _verify_proof(case)
        if error:
            failures.append(error)
        for record in case.get("successful_runs", []) or []:
            record_archive = str(record.get("archive") or "")
            if not record_archive:
                failures.append(f"{case.get('case_id', '<unknown>')}: successful run has no archive")
                continue
            record_root = _safe_bundle_path(record_archive)
            record_report = record_root / str(record.get("report") or "")
            record_proof = record_root / str(record.get("proof") or "")
            if not record_report.is_file() or not record_proof.is_file():
                failures.append(f"{case.get('case_id', '<unknown>')}: successful run artifacts are incomplete")
                continue
            expected_report_hash = record.get("report_sha256")
            if expected_report_hash and not _artifact_hash_matches(
                    record_report.read_bytes(), expected_report_hash, record_report.name):
                failures.append(f"{case.get('case_id', '<unknown>')}: successful run report hash changed")
                continue
            if record.get("input_fingerprint") != _case_input_fingerprint(case):
                failures.append(f"{case.get('case_id', '<unknown>')}: successful run input fingerprint differs")
                continue
            if record.get("proof_kind") == "full_e2e":
                proof_report = _read_json(record_proof)
                closure = proof_report.get("closure_validation") or {}
                if closure.get("accepted") is not True or closure.get("failures") != []:
                    failures.append(f"{case.get('case_id', '<unknown>')}: successful run proof is not accepted")
            elif record.get("proof_kind") in {"full_gate", "closure"}:
                proof_report = _read_json(record_proof)
                checks = proof_report.get("checks")
                if (proof_report.get("accepted") is not True or proof_report.get("failures") != []
                        or not isinstance(checks, dict) or not checks or not all(value is True for value in checks.values())):
                    failures.append(f"{case.get('case_id', '<unknown>')}: successful run proof is not accepted")
            else:
                failures.append(f"{case.get('case_id', '<unknown>')}: successful run proof kind is unknown")
            if record.get("llm_model") is None:
                failures.append(f"{case.get('case_id', '<unknown>')}: successful run has no model identity")
            seeds = record.get("stage_seeds") or {}
            expected_seed_keys = {
                "ccec_contract", "ccec_review", "ccec_evidence",
            }
            if record.get("ctpc_required", True):
                expected_seed_keys.update({"ctpc_contract", "ctpc_review", "ctpc_evidence"})
            if set(seeds) != expected_seed_keys or any(
                not (record_root / str(relative)).is_file() for relative in seeds.values()
            ):
                failures.append(f"{case.get('case_id', '<unknown>')}: successful run stage seeds are incomplete")

    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1

    print(f"Verified {len(cases)} frozen closed-loop results; evidence hashes and closure proofs match.")
    print("No LLM or external analysis service was called.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
