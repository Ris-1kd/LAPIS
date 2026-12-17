"""Audit existing propagation reports without running inference."""
import hashlib
import json
import os
from collections import Counter
from pathlib import Path

ROOT = Path(os.environ.get("LAPIS_PROPAGATION_REPORT_ROOT",
    "LAPIS-Experiments/reports/deepseek-propagation-32-v2-2026-12-14"))
DOC_PATH = Path(os.environ.get("LAPIS_PROPAGATION_DOC_PATH",
    "docs/experiment/propagation-gap-deepseek-2026-12-14.md"))
METRICS = ("markedSourceCount", "matchedSinkCount", "entryPointCount", "findingCount")


def read(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def review(inf, closure):
    trace = (closure.get("trace_validation") or {}).get("accepted")
    stages = {key: closure[key].get("status", "unknown")
              for key in (
                  "ctpc_llm_b_review", "ccec_llm_b_review",
                  "ctpc_three_way", "ccec_three_way",
              ) if closure.get(key)}
    notes = []
    if inf.get("final_result") == "error":
        notes.append("最终运行出错")
    if inf.get("executed_repair_order") == [] and not stages:
        if inf.get("predicted_gap_type") == "insufficient_baseline_evidence":
            notes.append("基线证据不足，未启动修复")
        else:
            notes.append("未启动修复")
    for key, status in stages.items():
        record = closure[key]
        if status == "error":
            notes.append({
                "candidate_edges must be non-empty": "CCEC 候选列表为空，验证无法执行",
                "The read operation timed out": "验证阶段读取超时",
            }.get(record.get("error"), "验证执行异常"))
        elif status == "rejected":
            failed = [s["sample"] for s in record.get("sample_results", []) if s.get("passed") is False]
            notes.append("未通过的验证样例为 " + "、".join(failed) if failed else "验证拒绝，缺少样例明细")
        elif status == "needs_revision":
            notes.append("验证要求修订")
        elif status == "accepted" and inf.get("final_result") == "no_finding":
            notes.append("三分验证通过，最终运行未报告结果")
    if trace is False:
        notes.append("链路验证明确拒绝")
    return {
        "observations": notes,
        "trace_status": "accepted" if trace is True else "rejected" if trace is False else "unrecorded",
        "validation_status": ", ".join(f"{key}={value}" for key, value in stages.items()) or "unrecorded",
        "pass_at_without_closure": inf.get("pass_at") is not None and inf.get("closure_accepted") is not True,
    }


def audit(folder):
    report = folder / "end_to_end_report.json"
    data = read(report)
    inf = data.get("inference_result", {})
    digest = report.with_suffix(".sha256")
    verified = (hashlib.sha256(report.read_bytes()).hexdigest() in
                digest.read_text().split()[:1]) if report.exists() and digest.exists() else None
    retry = any(s.get("name") == "baseline_timeout_retry" for s in data.get("stages", []))
    runs = folder / "runs"
    label = "baseline-retry-large" if retry else "baseline"
    baseline = read(runs / (label + "_full_cve_report.json"))
    metrics = baseline.get("summary") or {}
    final = Path(data.get("artifacts", {}).get("final_run") or "").name
    code = read(runs / final).get("returncode") if final else None
    closure = data.get("closure_validation") or {}
    validation = closure.get("ctpc_llm_b_review") or closure.get("ctpc_three_way") or {}
    edits = None
    if validation.get("validation_dir"):
        # Resolve saved absolute paths within this case only.
        parts = Path(validation["validation_dir"]).parts
        if folder.name in parts:
            suffix = parts[parts.index(folder.name)+1:]
            if suffix[:2] == ("ctpc", "validation") and ".." not in suffix:
                attempt = validation.get("attempt", 1)
                name = "ctpc_validation_response" + (f".attempt-{attempt}" if attempt != 1 else "") + ".json"
                response = read(folder.joinpath(*suffix).parent.parent / name)
                if response:
                    edits = {k: v["normalization"] for k, v in response.items()
                             if isinstance(v, dict) and v.get("normalization")}
    return dict(inf, review=review(inf, data.get("closure_validation") or {}),
                case_id=folder.name, final_result=inf.get("final_result", "pending"),
                report=str(report) if report.exists() else None, sha256_matches=verified,
                oracle_accessed=data.get("oracle_accessed"), sample_edits=edits,
                baseline=dict({k: metrics.get(k) for k in METRICS}, returncode=baseline.get("returncode")),
                baseline_retry=retry, final_returncode=code,
                trace_validation=(data.get("closure_validation") or {}).get("trace_validation", {}))


def main():
    manifests = Path("LAPIS-Experiments/benchmarks/propagation_gap").glob("*/manifest.json")
    rows = [audit(ROOT / "reports" / p.parent.name) for p in sorted(manifests)
            if p.parent.name != "_TEMPLATE_CASE"]
    batch_report = read(ROOT / "benchmark_suite_report.json")
    batch_by_case = {item.get("case_id"): item for item in batch_report.get("cases", [])}
    for row in rows:
        if row["report"]:
            continue
        batch = batch_by_case.get(row["case_id"], {})
        if batch.get("final_result") == "error":
            row["final_result"] = "error"
            row["raw_final_result"] = "error"
            row["batch_error"] = batch.get("error") or "pipeline reported error before e2e artifact"
            row["closure_failures"] = ["pipeline_error"]
            row["review"] = {"trace_status": "unrecorded", "validation_status": "unrecorded",
                              "pass_at_without_closure": False,
                              "observations": [row["batch_error"]]}
    done = [r for r in rows if r["report"] or r.get("batch_error")]
    if not done:
        raise SystemExit("No matching reports. Existing summary preserved.")
    accepted = [r for r in done if r.get("closure_accepted") is True]
    flags = [r["oracle_accessed"] for r in rows]
    counts = Counter(r["final_result"] for r in rows)
    failures = Counter(f for r in done for f in r.get("closure_failures", []))
    groups = Counter((r["final_result"], r["review"]["validation_status"], r["review"]["trace_status"])
                     for r in done)
    breakdown = [dict(result=a, validation=b, trace=c, count=n)
                 for (a,b,c),n in sorted(groups.items())]
    premature = [r["case_id"] for r in done if r["review"]["pass_at_without_closure"]]
    summary = dict(schema_version="lapis.propagation_blind_summary.v2", suite=ROOT.name,
                   status="complete" if len(done) == len(rows) else "incomplete",
                   oracle_accessed=True if any(x is True for x in flags) else
                   False if all(x is False for x in flags) else None,
                   case_count=len(rows), completed_count=len(done), closure_accepted_count=len(accepted),
                   final_result_counts=counts, failure_counts=failures, validation_breakdown=breakdown,
                   pass_at_without_closure=premature, independent_accuracy=None,
                   predicted_gap_type_counts=Counter(r.get("predicted_gap_type") for r in done), cases=rows)
    md = [f"# Propagation-gap DeepSeek 历史批测复核（{len(rows)} 例）", "",
          f"数据目录 `{ROOT}`。只汇总本目录的既有结果，未重新调用模型。", "",
          f"已生成有效结果字段的报告 {len(done)}/{len(rows)}。历史闭环通过 {len(accepted)}/{len(done)}"
          f"（{len(accepted)/len(done):.2%}），其中 {sum(bool(r['sample_edits']) for r in accepted)} 例在最终验证响应中有样例改写标记。"
          "未做独立答案对照，无法计算链路正确率。", "",
          f"{sum(r['sha256_matches'] is True for r in done)} 份报告与随附 SHA-256 一致。"
          f"{sum(x is False for x in flags)} 份报告声明 `oracle_accessed=false`。这些记录无法独立证明盲测隔离。", "",
          "## 结果分布", "", *[f"- `{k}` {v} 例" for k,v in counts.items()], "",
          "## 验证记录交叉核对", "",
          "每个样本只计一次。unrecorded 表示没有可用的判定记录，error 表示执行出错，needs_revision 表示需要修订。"
          "下表描述最终记录，不能单凭这些状态判定模型错误或验证器误拒。", "",
          "| 最终结果 | 三分验证 | 链路验证 | 数量 |", "|---|---|---|---:|",
          *[f"| {a} | {b} | {c} | {n} |" for (a,b,c),n in sorted(groups.items())], "",
          f"链路验证明确拒绝 {sum(r['review']['trace_status']=='rejected' for r in done)} 例，"
          f"无判定记录 {sum(r['review']['trace_status']=='unrecorded' for r in done)} 例。"
          "原始检查项 trace_validation_accepted 缺失或未满足时都可能计入失败。", "",
          f"有 {len(premature)} 例记录了 pass_at 但闭环未通过。统计保留原值，仅按 closure_accepted 计算历史通过数。"
          + "、".join(premature), "",
          "## 超时记录", ""]
    for r in done:
        if r["baseline_retry"] or r["final_returncode"] == 124:
            codes = [read(p).get("returncode") for p in
                     (Path(r["report"]).parent / "runs").glob("post-*_full_cve_report.json")]
            md.append(f"- {r['case_id']} 的基线重试标记为 {r['baseline_retry']}，采用的基线退出码为 {r['baseline']['returncode']}。"
                      f"现存后续运行记录中 {codes.count(124)}/{len(codes)} 次返回 124，最终退出码为 {r['final_returncode']}。")
    md += ["", "## 未通过的检查项", "", "同一样本可能缺少多项证据。运行错误也可能导致检查未通过，次数不能相加。", "",
           *[f"- `{k}` {v} 例" for k,v in failures.most_common()], "",
           "## 样本明细", "", "基线四列依次为源、汇、入口、发现数。改写列仅核对最终 CTPC 验证响应中的标记。空缺用 — 表示。", "",
           "| 样本 | 初判 | 基线 | 结果 | 历史通过 | 样例改写 | 三分验证 | 链路验证 | 未通过项 |", "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        base = "/".join(str(r["baseline"][k]) if r["baseline"][k] is not None else "—" for k in METRICS)
        edits = r["sample_edits"]
        note = ", ".join(edits.values()) if edits else ("未见标记" if edits == {} else "—")
        md.append(" | ".join(["", r["case_id"], r.get("predicted_gap_type","—"), base, r["final_result"],
                             str(r.get("closure_accepted","—")), note, r["review"]["validation_status"],
                             r["review"]["trace_status"], ", ".join(r.get("closure_failures",[])) or "—", ""]).strip())
    md += ["", "## 逐例复核", "",
           "下表取自最终报告的 inference_result 和 closure_validation，仅说明已记录的失败环节。"
           "CCEC 是本次运行选择的处理分支，候选列表为空不能证明数据集标签错误。", "",
           "| 样本 | 最终状态 | 记录中的证据 |", "|---|---|---|"]
    for r in done:
        if r.get("closure_accepted") is False:
            note = "。".join(r["review"]["observations"]) or "记录不足"
            md.append(f"| {r['case_id']} | {r['final_result']} | {note} |")
    DOC_PATH.parent.mkdir(parents=True, exist_ok=True)
    DOC_PATH.write_text("\n".join(md)+"\n", encoding="utf-8")
    (ROOT / "propagation_gap_final_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
