"""Aggregate auditable CCEC blind feedback experiments."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def summarize_ccec_blind_suite(reports_root: Path, out_path: Path) -> dict[str, Any]:
    """Summarize frozen inference reports without opening hidden oracles."""

    rows: list[dict[str, Any]] = []
    for inference_path in sorted(reports_root.rglob("end_to_end_report.json")):
        inference = _load(inference_path)
        if inference.get("schema_version") != "lapis.blind_inference.v1":
            continue
        chain_value = (inference.get("artifacts") or {}).get("ccec_feedback_chain")
        if not chain_value:
            continue
        chain_path = Path(chain_value)
        if not chain_path.is_absolute():
            chain_path = inference_path.parent / chain_path
        if not chain_path.is_file():
            rows.append({
                "case_key": inference.get("case_key"),
                "status": "missing_feedback_chain",
                "inference": str(inference_path),
            })
            continue
        chain = _load(chain_path)
        trace_path = inference_path.parent / "trace_validation.json"
        trace = _load(trace_path) if trace_path.is_file() else None
        attempts = chain.get("attempts") or []
        rows.append({
            "case_key": inference.get("case_key"),
            "status": "complete",
            "predicted_gap_type": (inference.get("inference_result") or {}).get("predicted_gap_type"),
            "selected_repair_order": (inference.get("inference_result") or {}).get("selected_repair_order"),
            "final_result": (inference.get("inference_result") or {}).get("final_result"),
            "attempts_generated": chain.get("attempts_generated", 0),
            "attempts_executed": chain.get("attempts_executed", 0),
            "pass_at": chain.get("pass_at"),
            "success": chain.get("success") is True,
            "trace_validation": str(trace_path) if trace else None,
            "correct_finding": trace.get("accepted") is True if trace else None,
            "termination_reason": chain.get("termination_reason"),
            "failure_kinds": [
                (item.get("feedback") or {}).get("failure_kind")
                for item in attempts
                if (item.get("feedback") or {}).get("failure_kind")
            ],
            "inference": str(inference_path),
            "feedback_chain": str(chain_path),
            "freeze_digest": str(inference_path.with_suffix(".sha256")),
            "freeze_present": inference_path.with_suffix(".sha256").is_file(),
            "oracle_accessed": inference.get("oracle_accessed"),
        })

    complete = [row for row in rows if row.get("status") == "complete"]
    failures = Counter(
        kind
        for row in complete
        for kind in row.get("failure_kinds") or []
        if kind != "complete_trace"
    )
    report = {
        "schema_version": "lapis.ccec_blind_suite.v1",
        "reports_root": str(reports_root.resolve()),
        "case_count": len(rows),
        "complete_case_count": len(complete),
        "success_count": sum(1 for row in complete if row["success"]),
        "trace_evaluated_count": sum(1 for row in complete if row.get("correct_finding") is not None),
        "correct_finding_count": sum(1 for row in complete if row.get("correct_finding") is True),
        "success_rate": (
            sum(1 for row in complete if row["success"]) / len(complete) if complete else 0.0
        ),
        "pass_at_1": sum(1 for row in complete if row.get("pass_at") == 1),
        "pass_with_feedback": sum(1 for row in complete if (row.get("pass_at") or 0) > 1),
        "frozen_count": sum(1 for row in complete if row.get("freeze_present")),
        "oracle_isolation_count": sum(1 for row in complete if row.get("oracle_accessed") is False),
        "failure_kind_counts": dict(sorted(failures.items())),
        "cases": rows,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out_path.with_suffix(".md").write_text(render_ccec_suite_markdown(report), encoding="utf-8")
    return report


def render_ccec_suite_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# CCEC Blind Feedback Suite",
        "",
        f"- Cases: `{report['case_count']}`",
        f"- Complete: `{report['complete_case_count']}`",
        f"- Success: `{report['success_count']}`",
        f"- Trace evaluated: `{report['trace_evaluated_count']}`",
        f"- Correct finding: `{report['correct_finding_count']}`",
        f"- Success rate: `{report['success_rate']:.3f}`",
        f"- Pass@1: `{report['pass_at_1']}`",
        f"- Pass after feedback: `{report['pass_with_feedback']}`",
        f"- Frozen: `{report['frozen_count']}`",
        f"- Oracle isolated: `{report['oracle_isolation_count']}`",
        "",
        "| Case key | Predicted | Attempts | Pass@ | Result | Correct trace | Stop |",
        "|---|---|---:|---:|---|---|---|",
    ]
    for item in report["cases"]:
        lines.append(
            f"| {item.get('case_key')} | {item.get('predicted_gap_type')} | "
            f"{item.get('attempts_executed')} | {item.get('pass_at')} | "
            f"{item.get('final_result')} | {item.get('correct_finding')} | "
            f"{item.get('termination_reason') or item.get('status')} |"
        )
    lines.append("")
    return "\n".join(lines)
