# no_gap_control DeepSeek 盲测结果复核（2026-12-14）

Benchmark 当前有 26 个 no_gap_control 样本。历史目录中有三份统计产物，统计口径不同，不能把它们合并成同一个准确率。

| 产物 | 记录样本 | closure 通过 | 结果分布或说明 |
|---|---:|---:|---|
| `benchmark_suite_report.json` | 26 | 15 | finding 15，no_finding 6，invalid_finding 5 |
| `no_gap_control_summary.json` | 26 | 20 | 其中 6 个记录为 no_finding |
| `no_gap_control_final_summary.json` | 24 | 24 | 全部 finding；没有包含 benchmark 中另外 2 个样本 |

因此，完整类别的首轮批测记录为 15/26 闭环通过。另两份汇总说明经过后处理后，20 个完整样本通过，24 行子集全部通过。两份后处理汇总都没有提供统一的逐例新鲜 YASA 重跑证据来解释数字差异，24 行最终表也缺少两个 benchmark case。论文统计应以逐 case 原始运行记录重新冻结后再确定。

no-gap 的验收标准是 baseline finding、合法 source/sink trace、`trace_validation.accepted=true`，并且不应调用 CCEC 或 CTPC。Closure gate 通过证明机械检查满足，不代表对独立漏洞语义 oracle 的正确性评估。

四类总体数量为 connectivity_gap 19、propagation_gap 32、mixed_case 23、no_gap_control 26，共 100 个样本。no-gap 的后处理正确率尚无冻结 oracle 的独立评估结果。

原始数据位于 `LAPIS-Experiments/reports/deepseek-no-gap-control-2026-12-14/`。详细四类对比见 [four-category-summary-2026-12-15.md](four-category-summary-2026-12-15.md)。
