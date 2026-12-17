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


def _normalize_chain_item(item: Any) -> tuple[str, int | None]:
    if isinstance(item, str):
        return item.replace("\\", "/"), None
    if not isinstance(item, dict):
        return str(item), None
    file_name = item.get("file") or item.get("uri") or item.get("path") or item.get("location") or ""
    line = item.get("line") or item.get("startLine")
    normalized = str(file_name).replace("\\", "/")
    if normalized.startswith("file://"):
        normalized = normalized[7:]
    normalized = normalized.lstrip("/")
    return normalized, int(line) if isinstance(line, int) else None


def _chain_item_matches(expected: tuple[str, int | None], actual: tuple[str, int | None]) -> bool:
    expected_file, expected_line = expected
    actual_file, actual_line = actual
    return (
        bool(actual_file and expected_file)
        and (actual_file == expected_file or actual_file.endswith("/" + expected_file)
             or expected_file.endswith("/" + actual_file))
        and (expected_line is None or expected_line == actual_line)
    )


def _order_is_preserved(expected: list[Any], actual: list[Any]) -> bool:
    if not expected:
        return True
    index = 0
    for item in actual:
        if item == expected[index]:
            index += 1
            if index == len(expected):
                return True
    return False


def _oracle_chain(oracle: dict[str, Any]) -> list[tuple[str, int | None]] | None:
    chain = (
        oracle.get("source_to_sink_chain")
        or oracle.get("expected_chain")
        or oracle.get("chain")
        or (oracle.get("classification") or {}).get("expected_chain")
    )
    if not isinstance(chain, list):
        return None
    return [_normalize_chain_item(item) for item in chain]


def _effective_gap_type(inferred: dict[str, Any]) -> str | None:
    """Classify a staged repair by the route actually executed.

    This prevents a mixed case that initially exposes only CCEC evidence from
    being rejected merely because its first diagnosis was connectivity_gap.
    """
    explicit = inferred.get("effective_gap_type")
    if explicit:
        return explicit
    order = set(inferred.get("executed_repair_order") or [])
    if {"ccec", "ctpc"}.issubset(order):
        return "mixed_case"
    if "ccec" in order:
        return "connectivity_gap"
    if "ctpc" in order:
        return "propagation_gap"
    return inferred.get("final_diagnosis") or inferred.get("predicted_gap_type")


def _inferred_paths(inference: dict[str, Any]) -> list[list[tuple[str, int | None]]]:
    artifacts = inference.get("artifacts") or {}
    final_report = None
    for key in ("final_run", "post_ctpc_run", "post_ccec_run", "baseline_run"):
        value = artifacts.get(key)
        if value and Path(value).is_file():
            final_report = _load(Path(value))
            break
    if not final_report:
        return []
    report_dir = Path(final_report.get("report_dir") or "")
    sarif_path = report_dir / "report.sarif"
    if not sarif_path.is_file():
        return []
    sarif = _load(sarif_path)
    paths = []
    for run in sarif.get("runs") or []:
        for result in run.get("results") or []:
            for flow in result.get("codeFlows") or []:
                for thread in flow.get("threadFlows") or []:
                    locations = []
                    for item in thread.get("locations") or []:
                        physical = (item.get("location") or {}).get("physicalLocation") or {}
                        uri = (physical.get("artifactLocation") or {}).get("uri")
                        line = (physical.get("region") or {}).get("startLine")
                        if uri:
                            locations.append(_normalize_chain_item({"uri": uri, "line": line}))
                    if locations:
                        paths.append(locations)
    return paths


def _inferred_chain(inference):
    """Return one observed path for legacy consumers of the single-path interface."""
    return next(iter(_inferred_paths(inference)), [])


def _ordered_positions(expected, path):
    positions = []
    for index, actual in enumerate(path):
        if len(positions) == len(expected):
            break
        if _chain_item_matches(expected[len(positions)], actual):
            positions.append(index)
    return positions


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
    effective_gap = _effective_gap_type(inferred)
    selected_order = inferred.get("executed_repair_order") or inferred.get("selected_repair_order") or []
    final_result = inferred.get("final_result")
    expected_chain = _oracle_chain(oracle)
    paths = _inferred_paths(inference)
    inferred_chain = next(iter(paths), [])
    chain_match = None
    chain_details: dict[str, Any] = {"available": False}
    if expected_chain is not None:
        ordered_positions, inferred_chain = max(
            ((_ordered_positions(expected_chain, path), path) for path in paths),
            key=lambda pair: len(pair[0]), default=([], []),
        )
        matched = [any(_chain_item_matches(expected, actual) for actual in inferred_chain) for expected in expected_chain]
        ordered_match = len(ordered_positions) == len(expected_chain)
        chain_match = all(matched) and ordered_match
        chain_details = {
            "available": True,
            "expected_count": len(expected_chain),
            "inferred_count": len(inferred_chain),
            "missing": [item for item, present in zip(expected_chain, matched) if not present],
            "extra": [item for item in inferred_chain if not any(_chain_item_matches(expected, item) for expected in expected_chain)],
            "ordered_match": ordered_match,
            "matched_positions": ordered_positions,
        }
    checks = {
        "freeze_verified": freeze["verified"],
        "blind_inference_schema": inference.get("schema_version") == "lapis.blind_inference.v1",
        "oracle_not_accessed_during_inference": inference.get("oracle_accessed") is False,
        "gap_type_match": effective_gap == expected_gap if expected_gap is not None else None,
        "repair_order_match": _order_is_preserved(expected_order, selected_order) if expected_order else None,
        "final_result_match": final_result == expected_result if expected_result is not None else None,
        "source_to_sink_chain_match": chain_match,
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
            "effective_gap_type": effective_gap,
            "repair_order": selected_order,
            "final_result": final_result,
        },
        "expected": {
            "gap_type": expected_gap,
            "repair_order": expected_order,
            "final_result": expected_result,
            "source_to_sink_chain": expected_chain,
        },
        "inferred_chain": inferred_chain,
        "chain_comparison": chain_details,
        "evaluation_phase": "post_freeze_oracle_comparison",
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
        "source_to_sink_chain_correct": sum(1 for row in evaluated if row["checks"].get("source_to_sink_chain_match") is True),
        "cases": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "suite_evaluation.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return report
