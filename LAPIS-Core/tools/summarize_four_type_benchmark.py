"""Aggregate available four-category benchmark counts and evaluation status."""
from __future__ import annotations
import json
from collections import Counter
from pathlib import Path

BENCH = Path("LAPIS-Experiments/benchmarks")
FIRST = Path("LAPIS-Experiments/reports/deepseek-first-100-blind-2026-12-14-v2/benchmark_suite_report.json")
CONNECTIVITY = Path("LAPIS-Experiments/reports/pr-12-15-connectivity-v2-2026-12-15/benchmark_suite_report.json")
NO_GAP = Path("LAPIS-Experiments/reports/deepseek-no-gap-control-2026-12-14/benchmark_suite_report.json")
NO_GAP_POSTHOC = Path("LAPIS-Experiments/reports/deepseek-no-gap-control-2026-12-14/no_gap_control_final_summary.json")
PROP = Path("LAPIS-Experiments/reports/deepseek-propagation-32-v6-2026-12-15/benchmark_suite_report.json")
PROP_EVAL = Path("LAPIS-Experiments/reports/deepseek-propagation-32-v6-2026-12-15/evaluation/results/suite_evaluation.json")
OUT = Path("LAPIS-Experiments/reports/four-category-summary-2026-12-15.json")
DOC = Path("docs/experiment/four-category-summary-2026-12-15.md")


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def cases_in(report, category):
    return [row for row in (report or {}).get("cases", []) if row.get("category") == category]


def count_cases(category):
    return sum(1 for p in (BENCH / category).glob("*/manifest.json") if p.parent.name != "_TEMPLATE_CASE")


def main():
    first, no_gap, posthoc, prop, evaluation = map(read, [FIRST, NO_GAP, NO_GAP_POSTHOC, PROP, PROP_EVAL])
    rows = []
    for category in ("connectivity_gap", "propagation_gap", "mixed_case", "no_gap_control"):
        benchmark_n = count_cases(category)
        if category == "propagation_gap":
            tested = cases_in(prop, category)
            eval_rows = [x for x in (evaluation or {}).get("cases", []) if x.get("status") == "evaluated"]
            base = {"suite": PROP.parent.name, "tested": len(tested),
                    "closure_pass": sum(x.get("closure_accepted") is True for x in tested),
                    "result_counts": dict(Counter(x.get("final_result") for x in tested))}
            independent = {"evaluated": len(eval_rows), "full_accept": (evaluation or {}).get("accepted_count", 0),
                           "full_accept_rate_of_evaluated": ((evaluation or {}).get("accepted_count", 0) / len(eval_rows)) if eval_rows else None,
                           "gap_type_correct": (evaluation or {}).get("gap_type_correct"),
                           "final_result_correct": (evaluation or {}).get("final_result_correct"),
                           "endpoint_chain_match": (evaluation or {}).get("source_to_sink_chain_correct"),
                           "endpoint_chain_note": "Manifest source/sink endpoints were supplied as inference hints. This checks reported endpoint trace matching, not independent source discovery or all intermediate edges."}
        elif category == "no_gap_control":
            tested = cases_in(no_gap, category)
            post_rows = (posthoc or {}).get("rows", [])
            base = {"suite": NO_GAP.parent.name, "tested": len(tested),
                    "closure_pass": sum(x.get("closure_accepted") is True for x in tested),
                    "result_counts": dict(Counter(x.get("final_result") for x in tested)),
                    "posthoc_reported_subset": len(post_rows),
                    "posthoc_closure_pass": sum(x.get("closure") is True for x in post_rows)}
            independent = None
        else:
            selected = CONNECTIVITY if category == "connectivity_gap" and CONNECTIVITY.is_file() else FIRST
            suite_name = selected.parent.name
            source_report = read(selected) if selected == CONNECTIVITY else first
            tested = cases_in(source_report, category)
            base = {"suite": FIRST.parent.name, "tested": len(tested),
                    "closure_pass": sum(x.get("closure_accepted") is True for x in tested),
                    "result_counts": dict(Counter(x.get("final_result") for x in tested))}
            base["suite"] = suite_name
            if selected == CONNECTIVITY:
                base["analyzer_revision"] = "PR #9 merged on integrate-pr-12-15, plus benchmark PoC path normalization fix"
            independent = None
        rows.append({"category": category, "benchmark_samples": benchmark_n,
                     "latest_available_run": base, "independent_evaluation": independent})

    total = sum(r["benchmark_samples"] for r in rows)
    snapshot_pass = sum(r["latest_available_run"]["closure_pass"] for r in rows)
    report = {
        "schema_version": "lapis.four_category_experiment_summary.v1",
        "date": "2026-12-15",
        "benchmark_total": total,
        "benchmark_categories": rows,
        "cross_category_closure_pass_total": snapshot_pass,
        "cross_category_closure_pass_rate": snapshot_pass / total if total else None,
        "cross_category_note": "Per-category runs have different dates and evaluation protocols. The cross-category pass count is a descriptive snapshot, not a controlled accuracy estimate.",
    }
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md = ["# 四类 benchmark 测试结果汇总", "",
          f"Benchmark 共 {total} 个样本。类别运行时间和评估口径不同，下面按类别列出可用结果。", "",
          "| 类别 | 样本数 | 可用运行 / 测试数 | 闭环通过 | 闭环通过率 | 独立评估 |", "|---|---:|---:|---:|---:|---|"]
    for r in rows:
        run = r["latest_available_run"]
        rate = run["closure_pass"] / run["tested"] if run["tested"] else 0
        ev = r["independent_evaluation"]
        ev_text = f"{ev['full_accept']}/{ev['evaluated']} 完整匹配" if ev else "未提供独立评估"
        if r["category"] == "no_gap_control":
            ev_text += f"；后处理复核 {run['posthoc_closure_pass']}/{run['posthoc_reported_subset']}"
        md.append(f"| `{r['category']}` | {r['benchmark_samples']} | {run['tested']} | {run['closure_pass']} | {rate:.1%} | {ev_text} |")
    md += ["", f"按每类当前可用运行直接相加，闭环通过 {snapshot_pass}/{total}（{snapshot_pass/total:.1%}）。", "",
           "connectivity 已在 PR #9 本地合并分支（含 benchmark PoC 路径修复）重新批测，19 例均有报告，结果全为 no_finding，闭环通过 0 例。mixed_case 仍引用 100-case 首轮结果。no-gap 来自分类批次，propagation 来自 v6 新版重跑。各批次时间和评估口径不同，总率只能作为当前状态快照，不能作为统一实验协议下的论文准确率。", "",
           "Propagation 冻结后评估为 2/30 完整匹配。评估的 source/sink 端点来自 manifest，并且作为端点提示进入了推断阶段，所以该检查不证明模型独立发现端点，也不完整评价每个中间链路。", "",
           "No-gap 后处理汇总覆盖 24 个样本，其中 24 个 closure 通过。当前 benchmark 类别有 26 个样本，因此另 2 个没有进入这份后处理汇总。"]
    DOC.parent.mkdir(parents=True, exist_ok=True)
    DOC.write_text("\n".join(md) + "\n", encoding="utf-8")
    print(json.dumps({"benchmark_total": total, "closure_pass": snapshot_pass, "rate": snapshot_pass / total}, ensure_ascii=False))


if __name__ == "__main__":
    main()
