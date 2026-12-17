import json
from collections import Counter
from pathlib import Path


def analyze_failures(path):
    """Read a LAPIS suite and aggregate the recorded failure signals."""
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    full = isinstance(data, list)
    rows = data if full else data["cases"]
    cases = {}
    for row in rows:
        key = row["case_id"]
        if not key or Path(key).name != key or key in ("..", ".") or key in cases:
            raise ValueError("Invalid or duplicate case_id")
        base = path.parent / key / "e2e" if full else path.parent / "reports" / key
        detail = base / "end_to_end_report.json"
        report = json.loads(detail.read_text(encoding="utf-8")) if detail.exists() else {}
        inference = report.get("inference_result") or {}
        closure = report.get("closure_validation") or {}
        outcome = row.get("final_result")
        passed = row.get("closure_accepted")
        flags = []
        if outcome in ("error", "runner_error") or row.get("returncode"):
            flags.append("execution_error")
        if not report:
            flags.append("missing_detail")
        if inference.get("predicted_gap_type") == "insufficient_baseline_evidence":
            flags.append("insufficient_evidence")
        if any(s.get("status") == "structure_rejected" or s.get("validation_status") == "rejected"
               for s in report.get("stages", [])):
            flags.append("structure_rejected")
        for name in (
            "ctpc_llm_b_review", "ccec_llm_b_review",
            "ctpc_three_way", "ccec_three_way",
        ):
            status = (closure.get(name) or {}).get("status")
            if status and status != "accepted":
                flags.append(name + "_" + status)
        trace = closure.get("trace_validation") or {}
        if trace.get("accepted") is False:
            flags.append("trace_rejected")
            findings = trace.get("findings") or []
            if findings and all(f.get("expected_source_present") is False or
                                f.get("expected_sink_present") is False for f in findings):
                flags.append("endpoint_mismatch")
        cases[key] = dict(result=outcome, accepted=passed, signals=flags,
                          checks=inference.get("closure_failures", row.get("closure_failures", [])))
    return {"total": len(cases), "accepted": sum(x["accepted"] is True for x in cases.values()),
            "signals": Counter(f for x in cases.values() if x["accepted"] is False
                               for f in x["signals"]), "cases": cases}
