# propagation_gap 22 例 DeepSeek 新鲜批测（AIT Core 重分类后）

## 批测口径

- 只运行 `propagation_gap` 目录中的 22 个真实 benchmark；模板已排除。
- 新结果目录：`/tmp/lapis-propagation-gap-22-deepseek-2026-12-22/result/`。
- 模型：DeepSeek Chat；`oracle_accessed=false`。
- 结果：**12/22 闭环通过（54.5%）**；另有 8 个 no-finding、2 个执行 error。
- 全量批测尚未覆盖 benchmark oracle，因此“正确率”不能由此通过率推出。

## 每例结果

| Benchmark | 初判 | 结果 | 闭环 | 主要阻塞 |
|---|---|---|---:|---|
| PyMySQL | propagation_gap | finding | 通过 | — |
| LlamaIndex | propagation_gap | finding | 通过 | — |
| ONNX | propagation_gap | finding | 通过 | — |
| BentoML | insufficient_baseline_evidence | no_finding | 未通过 | baseline source/sink 与调用上下文不足，未准入修复 |
| Spotipy | connectivity_gap | no_finding | 未通过 | 低置信 CCEC defer；source-rooted 候选/callgraph corridor 不足 |
| Pyrofork | connectivity_gap | no_finding | 未通过 | 低置信 CCEC defer；source-rooted 候选/callgraph corridor 不足 |
| Langflow | propagation_gap | finding | 通过 | — |
| LangChain Chatchat | propagation_gap | no_finding | 未通过 | CTPC 静态 AST 图未证明 source-to-sink 路径，CTPC gate 跳过 |
| jaraco-context | propagation_gap | finding | 通过 | — |
| Gakido | connectivity_gap | no_finding | 未通过 | 4 个 CCEC 候选被结构校验拒绝；LLM-B 重试报错 |
| Mesop | propagation_gap | finding | 通过 | — |
| DeepDiff | connectivity_gap | no_finding | 未通过 | 低置信 CCEC defer；source-rooted 候选/callgraph corridor 不足 |
| PraisonAI 39306 | propagation_gap | error | 未通过 | CTPC LLM-B accepted，但 post-CTPC YASA scan 超时，未得到 finding |
| Poetry | propagation_gap | finding | 通过 | — |
| PraisonAI 44340 | propagation_gap | error | 未通过 | CTPC LLM-B accepted，但 post-CTPC YASA scan 超时，未得到 finding |
| MindSQL | connectivity_gap | finding | 通过 | 本批运行时位于 propagation_gap；后续 CTPC-only ablation（不加载 CCEC）仍 finding 且 trace accepted，证明 CCEC 非必需，现归回 propagation_gap |
| Trestle 46345 | propagation_gap | finding | 通过 | — |
| Trestle 46439 | propagation_gap | finding | 通过 | — |
| Glances | connectivity_gap | no_finding | 未通过 | 低置信 CCEC defer；source-rooted 候选/callgraph corridor 不足 |
| Stata MCP | propagation_gap | finding | 通过 | — |
| FastMCP Telegram | propagation_gap | finding | 通过 | — |
| Ray | propagation_gap | no_finding | 未通过 | 本批静态图仍未证明 source-to-sink 路径，CTPC gate 跳过 |

## 分类与 trace 检查

- 初判分布：`propagation_gap` 15，`connectivity_gap` 6，`insufficient_baseline_evidence` 1。
- 按 benchmark 目录标签严格对照，15/22（68.2%）一致；6 例被判 connectivity，1 例 abstain 到 insufficient baseline。
- 12 个闭环 finding 的 source/sink trace 均通过 benchmark anchor 校验；没有 trace validator 报告 endpoint mismatch。
- 多个通过案例的 trace report 含多条 finding 记录：PyMySQL、LlamaIndex、ONNX、Langflow、jaraco-context、Poetry、MindSQL、Trestle 46345、Trestle 46439、Stata、FastMCP。它们均通过 trace 校验，但应继续去重审计，不能把 finding 条数直接当作独立漏洞数。

## 与单例定向复测的关系

本批完整 suite 运行时，Ray 被 gate 拦截，PraisonAI 两例超时。此前在定向复测中，Ray 曾闭环通过；该差异表示 full-suite 路由/证据生成仍有复现问题，不能用单例通过覆盖本次 22 例的失败记录。

本批运行时 AIT Core 在 `mixed_case`，MindSQL 在 `propagation_gap`。后续 CTPC-only ablation 证明 AIT Core、MindSQL 即使不加载 CCEC 也各自能产出 finding 且 source/sink trace 接受；因此两者都应归为 `propagation_gap`，不能用“流程执行过 CCEC→CTPC”单独证明 mixed。当前 manifest 统计为 `propagation_gap` 23、`mixed_case` 22、`connectivity_gap` 22、no-gap-control 合计 33（`no_gap_control` 8 + `safe` 25），总数 100。本批 22 例快照不含 AIT Core，故当前类别的完整 fresh E2E 率还需补测该例。
