"""Independent evaluation of frozen LAPIS inference reports."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def _load(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _verify_freeze(inference_path: Path) -> dict[str, Any]:
    """Verify the digest emitted when the inference report was frozen."""

    digest_path = inference_path.with_suffix(".sha256")
    actual = _sha256(inference_path)
    if not digest_path.is_file():
        return {
            "verified": False,
            "digest_path": str(digest_path),
            "expected_sha256": None,
            "actual_sha256": actual,
            "error": "missing inference freeze digest",
        }
    fields = digest_path.read_text(encoding="utf-8").strip().split()
    expected = fields[0].lower() if fields else ""
    valid_digest = len(expected) == 64 and all(char in "0123456789abcdef" for char in expected)
    verified = valid_digest and expected == actual
    return {
        "verified": verified,
        "digest_path": str(digest_path),
        "expected_sha256": expected or None,
        "actual_sha256": actual,
        "error": None if verified else "inference freeze digest mismatch or malformed digest",
    }


def evaluate_frozen_result(inference_path: Path, oracle_path: Path, out_path: Path) -> dict[str, Any]:
    """Compare a previously frozen inference result with a hidden oracle."""

    freeze = _verify_freeze(inference_path)
    inference = _load(inference_path)
    oracle = _load(oracle_path)
    inferred = inference.get("inference_result") or {}
    expected_gap = (
        (oracle.get("classification") or {}).get("expected_gap_type")
        or oracle.get("expected_gap_type")
        or oracle.get("gap_type")
    )
    expected_order = (
        (oracle.get("classification") or {}).get("expected_repair_order")
        or oracle.get("expected_repair_order")
        or []
    )
    expected_result = (
        (oracle.get("expected_result") or {}).get("result")
        if isinstance(oracle.get("expected_result"), dict)
        else oracle.get("expected_result")
    )
    expected_result = expected_result or oracle.get("expected")
    if expected_result is None and oracle.get("should_report") is not None:
        expected_result = "finding" if oracle["should_report"] else "no_finding"

    predicted_gap = inferred.get("predicted_gap_type")
    selected_order = inferred.get("selected_repair_order") or []
    final_result = inferred.get("final_result")
    checks = {
        "freeze_verified": freeze["verified"],
        "blind_inference_schema": inference.get("schema_version") == "lapis.blind_inference.v1",
        "oracle_not_accessed_during_inference": inference.get("oracle_accessed") is False,
        "gap_type_match": predicted_gap == expected_gap if expected_gap is not None else None,
        "repair_order_match": selected_order == expected_order if expected_order else None,
        "final_result_match": final_result == expected_result if expected_result is not None else None,
    }
    interpreted = [value for value in checks.values() if value is not None]
    accepted = bool(interpreted) and all(interpreted)
    report = {
        "schema_version": "lapis.frozen_evaluation.v1",
        "inference_sha256": freeze["actual_sha256"],
        "oracle_sha256": _sha256(oracle_path),
        "freeze": freeze,
        "predicted": {
            "gap_type": predicted_gap,
            "repair_order": selected_order,
            "final_result": final_result,
        },
        "expected": {
            "gap_type": expected_gap,
            "repair_order": expected_order,
            "final_result": expected_result,
        },
        "checks": checks,
        "accepted": accepted,
        "note": "The oracle was loaded only after the inference freeze digest was verified.",
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def evaluate_frozen_suite(suite_path: Path, oracle_root: Path, out_dir: Path) -> dict[str, Any]:
    """Evaluate every frozen case in a suite only after inference is complete."""

    suite = _load(suite_path)
    rows: list[dict[str, Any]] = []
    for item in suite.get("cases") or []:
        case_id = item.get("case_id")
        inference = Path(item["report"]) if item.get("report") else None
        oracle = oracle_root / f"{case_id}.json"
        if not inference or not inference.exists() or not oracle.exists():
            rows.append({"case_id": case_id, "status": "missing_input", "accepted": False})
            continue
        evaluation_path = out_dir / "cases" / f"{case_id}.evaluation.json"
        evaluation = evaluate_frozen_result(inference, oracle, evaluation_path)
        rows.append({
            "case_id": case_id,
            "status": "evaluated",
            "accepted": evaluation["accepted"],
            "checks": evaluation["checks"],
            "evaluation": str(evaluation_path),
        })
    evaluated = [row for row in rows if row["status"] == "evaluated"]
    report = {
        "schema_version": "lapis.frozen_suite_evaluation.v1",
        "suite_sha256": _sha256(suite_path),
        "case_count": len(rows),
        "evaluated_count": len(evaluated),
        "accepted_count": sum(1 for row in evaluated if row["accepted"]),
        "gap_type_correct": sum(1 for row in evaluated if row["checks"].get("gap_type_match") is True),
        "repair_order_correct": sum(1 for row in evaluated if row["checks"].get("repair_order_match") is True),
        "final_result_correct": sum(1 for row in evaluated if row["checks"].get("final_result_match") is True),
        "cases": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "suite_evaluation.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return report
