"""Audit endpoint rules, routing, contract consumption, and traces in one suite."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


def _read(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _baseline_counts(report: dict[str, Any]) -> dict[str, int] | None:
    summary = report.get("summary") or {}
    if not summary:
        return None
    return {key: int(summary.get(key, 0) or 0) for key in (
        "entryPointCount", "markedSourceCount", "matchedSinkCount", "findingCount",
    )}


def audit_benchmark_suite(suite_path: Path, out_path: Path) -> dict[str, Any]:
    """Audit all completed cases without accessing CVE oracle data."""

    suite = _read(suite_path)
    if not suite or not isinstance(suite.get("cases"), list):
        raise ValueError("expected a benchmark suite report")
    rows = []
    for item in suite["cases"]:
        category = str(item.get("category") or "unknown")
        report_path = Path(str(item.get("report") or ""))
        report = _read(report_path)
        if report is None:
            rows.append({
                "case_id": item.get("case_id"), "category": category,
                "status": "missing_end_to_end_report", "error": item.get("error"),
            })
            continue
        inference = report.get("inference_result") or {}
        closure = report.get("closure_validation") or {}
        artifacts = report.get("artifacts") or {}
        input_case = _read(Path(str(report.get("inference_case") or ""))) or {}
        baseline = _read(Path(str(artifacts.get("baseline_run") or ""))) or {}
        final_run = _read(Path(str(artifacts.get("final_run") or ""))) or baseline
        counts = _baseline_counts(baseline)
        ccec = (final_run.get("contract_consumption") or {}).get("ccec") or {}
        ctpc = (final_run.get("contract_consumption") or {}).get("ctpc") or {}
        route = inference.get("executed_repair_order") or []
        generated = input_case.get("endpoint_rule_generation") or {}
        runtime_action = input_case.get("endpoint_runtime_action")
        rows.append({
            "case_id": item.get("case_id"),
            "category": category,
            "status": "completed",
            "endpoint_rule_status": generated.get("status"),
            "endpoint_baseline_action": input_case.get("endpoint_baseline_action"),
            "endpoint_runtime_action": runtime_action,
            "corridor_diagnosis_required": runtime_action == "diagnose_source_to_sink_corridor",
            "baseline_counts": counts,
            "baseline_endpoint_complete": (
                all(counts.get(key, 0) > 0 for key in ("entryPointCount", "markedSourceCount", "matchedSinkCount"))
                if counts is not None else None
            ),
            "predicted_gap_type": inference.get("predicted_gap_type"),
            "effective_gap_type": inference.get("effective_gap_type"),
            "executed_repair_order": route,
            "ccec_review": (closure.get("ccec_llm_b_review") or {}).get("status"),
            "ctpc_review": (closure.get("ctpc_llm_b_review") or {}).get("status"),
            "ccec_consumed": int(ccec.get("materializedMatched", 0) or 0) > 0 if "ccec" in route else None,
            "ctpc_consumed": int(ctpc.get("forcedFindings", 0) or 0) > 0 if "ctpc" in route else None,
            "trace_accepted": (closure.get("trace_validation") or {}).get("accepted"),
            "final_result": inference.get("final_result"),
            "closure_accepted": inference.get("closure_accepted"),
            "closure_failures": inference.get("closure_failures") or [],
        })
    categories: dict[str, Any] = {}
    for category in sorted({row["category"] for row in rows}):
        group = [row for row in rows if row["category"] == category]
        complete = [row for row in group if row["status"] == "completed"]
        categories[category] = {
            "total": len(group),
            "completed": len(complete),
            "endpoint_rules_accepted": sum(row.get("endpoint_rule_status") == "accepted" for row in complete),
            "baseline_endpoint_complete": sum(row.get("baseline_endpoint_complete") is True for row in complete),
            "endpoint_baseline_actions": dict(Counter(row.get("endpoint_baseline_action") for row in complete)),
            "endpoint_runtime_actions": dict(Counter(row.get("endpoint_runtime_action") for row in complete)),
            "corridor_diagnosis_required": sum(row.get("corridor_diagnosis_required") is True for row in complete),
            "predicted_gap_types": dict(Counter(row.get("predicted_gap_type") for row in complete)),
            "effective_gap_types": dict(Counter(row.get("effective_gap_type") for row in complete)),
            "ccec_review_accepted": sum(row.get("ccec_review") == "accepted" for row in complete),
            "ctpc_review_accepted": sum(row.get("ctpc_review") == "accepted" for row in complete),
            "ccec_consumed": sum(row.get("ccec_consumed") is True for row in complete),
            "ctpc_consumed": sum(row.get("ctpc_consumed") is True for row in complete),
            "trace_accepted": sum(row.get("trace_accepted") is True for row in complete),
            "closure_accepted": sum(row.get("closure_accepted") is True for row in complete),
            "failure_counts": dict(Counter(failure for row in complete for failure in row.get("closure_failures", []))),
        }
    report = {
        "schema_version": "lapis.benchmark_suite_audit.v1",
        "suite": str(suite_path.resolve()),
        "oracle_accessed": False,
        "categories": categories,
        "cases": rows,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def register(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "audit-benchmark-suite",
        help="Audit endpoint rules, routing, contracts, and trace closure for a benchmark suite",
    )
    parser.add_argument("--suite", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)


def run_command(args: Any) -> None:
    audit_benchmark_suite(args.suite, args.out)
    print(args.out)
