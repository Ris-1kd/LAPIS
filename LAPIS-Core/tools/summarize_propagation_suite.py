"""Create a case-level diagnostic report for the propagation blind suite."""
from __future__ import annotations
import json, os
from collections import Counter
from pathlib import Path

ROOT = Path("LAPIS-Experiments/reports/deepseek-propagation-32-2026-12-14")
rows = []
for report in sorted((ROOT / "reports").glob("*/end_to_end_report.json")):
    case_id = report.parent.name
    data = json.loads(report.read_text())
    inf = data.get("inference_result", {})
    closure = data.get("closure_validation", {})
    baseline_path = Path(data.get("artifacts", {}).get("baseline_run", ""))
    baseline = json.loads(baseline_path.read_text()) if baseline_path.exists() else {}
    summary = baseline.get("summary") or {}
    failures = list(inf.get("closure_failures") or [])
    if not failures and inf.get("closure_accepted") is not True:
        failures = ["closure_not_accepted"]
    rows.append({
        "case_id": case_id,
        "predicted_gap_type": inf.get("predicted_gap_type"),
        "effective_gap_type": inf.get("effective_gap_type"),
        "selected_repair_order": inf.get("selected_repair_order", []),
        "executed_repair_order": inf.get("executed_repair_order", []),
        "raw_final_result": inf.get("raw_final_result"),
        "final_result": inf.get("final_result"),
        "closure_accepted": bool(inf.get("closure_accepted")),
        "closure_failures": failures,
        "attempt_count": inf.get("attempt_count"),
        "pass_at": inf.get("pass_at"),
        "baseline": {
            "markedSourceCount": summary.get("markedSourceCount", 0),
            "matchedSinkCount": summary.get("matchedSinkCount", 0),
            "entryPointCount": summary.get("entryPointCount", 0),
            "findingCount": summary.get("findingCount", 0),
            "returncode": baseline.get("returncode"),
        },
        "trace_validation": closure.get("trace_validation", {}),
        "report": str(report),
    })

# Keep the denominator honest when YASA itself times out before producing an
# end-to-end artifact.  These rows are infrastructure failures, not inferred
# no-findings, and remain visible in the final report for follow-up reruns.
manifest_root = Path("LAPIS-Experiments/benchmarks/propagation_gap")
observed = {r["case_id"] for r in rows}
for manifest in sorted(manifest_root.glob("*/manifest.json")):
    case_id = manifest.parent.name
    if case_id == "_TEMPLATE_CASE" or case_id in observed:
        continue
    rows.append({
        "case_id": case_id,
        "predicted_gap_type": None,
        "effective_gap_type": None,
        "selected_repair_order": [],
        "executed_repair_order": [],
        "raw_final_result": "infrastructure_timeout",
        "final_result": "infrastructure_timeout",
        "closure_accepted": False,
        "closure_failures": ["baseline_scan_timeout_before_scan_summary"],
        "attempt_count": 0,
        "pass_at": None,
        "baseline": {"markedSourceCount": 0, "matchedSinkCount": 0, "entryPointCount": 0, "findingCount": 0, "returncode": 124},
        "trace_validation": {},
        "report": None,
    })

counts = Counter(r["final_result"] for r in rows)
failure_counts = Counter(f for r in rows for f in r["closure_failures"])
summary = {
    "schema_version": "lapis.propagation_blind_summary.v1",
    "oracle_accessed": False,
    "suite": "deepseek-propagation-32-2026-12-14",
    "case_count": len(rows),
    "closure_accepted_count": sum(r["closure_accepted"] for r in rows),
    "final_result_counts": dict(counts),
    "predicted_gap_type_counts": dict(Counter(r["predicted_gap_type"] for r in rows)),
    "failure_counts": dict(failure_counts),
    "cases": rows,
}
(ROOT / "propagation_gap_final_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")

artifact_count = sum(r["report"] is not None for r in rows)
md = ["# Propagation-gap DeepSeek 盲测报告（32 cases）", "", "本报告由每个 case 的 `end_to_end_report.json` 自动汇总；盲测阶段未读取 benchmark manifest 的正确答案字段，`oracle_accessed=false`。", "", "## 总体结果", "", f"- 逻辑 case 数：{len(rows)}（其中 {artifact_count} 个生成了 e2e artifact，{len(rows)-artifact_count} 个在基线扫描阶段超时）", f"- closure accepted：{summary['closure_accepted_count']}", f"- final_result：{dict(counts)}", f"- 预测类别：{dict(Counter(r['predicted_gap_type'] for r in rows))}", "", "## 失败原因统计", ""]
for k, v in failure_counts.most_common(): md.append(f"- `{k}`：{v}")
md += ["", "## Case 明细", "", "| case | 预测类别 | 基线 S/Sink/EP/F | final | closure | 失败原因 |", "|---|---|---:|---|---|---|"]
for r in rows:
    b = r["baseline"]
    base = f"{b['markedSourceCount']}/{b['matchedSinkCount']}/{b['entryPointCount']}/{b['findingCount']}"
    fail = ", ".join(r["closure_failures"]) or "-"
    md.append(f"| `{r['case_id']}` | `{r['predicted_gap_type']}` | {base} | `{r['final_result']}` | `{r['closure_accepted']}` | {fail} |")
md += ["", "## 诊断与修复动作", "", "1. `final_result=no_finding` 且基线 source/sink/entrypoint 均为 0：优先检查 rule scope、入口文件是否被 staging、以及 YASA 是否成功解析；这不是 CTPC 验证失败。", "2. `ctpc_three_way_when_required`：说明 CTPC 契约没有通过三分验证，需依据 evidence pack 修正 call-edge/argument mapping，不能把 finding 强行视为通过。", "3. `ccec_materialized_when_required`：说明 CCEC 没有物化有效 receiver/callee，需修正候选边契约或重新分类为 propagation。", "4. `final_result=invalid_finding`：虽有 finding，但 trace validation/三分验证未接受，仍计为失败。", "", "本轮还修复了 YASA 启动器：使用 `node -r tsx/cjs`，避免长批量中 `npx tsx` 的 EPERM IPC 管道故障。"]
(Path("docs/experiment/propagation-gap-deepseek-2026-12-14.md")).write_text("\n".join(md) + "\n")
print(json.dumps({"cases": len(rows), "closure_accepted": summary["closure_accepted_count"], "final_result": dict(counts), "failures": dict(failure_counts)}, ensure_ascii=False))
