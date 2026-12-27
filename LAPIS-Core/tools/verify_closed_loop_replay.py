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


def _verify_checksums() -> list[str]:
    failures: list[str] = []
    for line in CHECKSUMS.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected, relative = line.split("  ", 1)
        path = _safe_bundle_path(relative)
        if not path.is_file():
            failures.append(f"missing artifact: {relative}")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            failures.append(f"SHA-256 mismatch: {relative}")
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
        error = _verify_proof(case)
        if error:
            failures.append(error)

    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1

    print(f"Verified {len(cases)} frozen closed-loop results; evidence hashes and closure proofs match.")
    print("No LLM or external analysis service was called.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
