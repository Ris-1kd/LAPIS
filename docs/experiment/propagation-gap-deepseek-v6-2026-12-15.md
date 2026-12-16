# Propagation-gap DeepSeek 历史批测复核（32 例）

数据目录 `LAPIS-Experiments/reports/deepseek-propagation-32-v6-2026-12-15`。只汇总本目录的既有结果，未重新调用模型。

已生成有效结果字段的报告 32/32。历史闭环通过 4/32（12.50%），其中 0 例在最终验证响应中有样例改写标记。未做独立答案对照，无法计算链路正确率。

30 份报告与随附 SHA-256 一致。30 份报告声明 `oracle_accessed=false`。这些记录无法独立证明盲测隔离。

## 结果分布

- `finding` 4 例
- `invalid_finding` 9 例
- `no_finding` 15 例
- `error` 4 例

## 验证记录交叉核对

每个样本只计一次。unrecorded 表示没有可用的判定记录，error 表示执行出错，needs_revision 表示需要修订。下表描述最终记录，不能单凭这些状态判定模型错误或验证器误拒。

| 最终结果 | 三分验证 | 链路验证 | 数量 |
|---|---|---|---:|
| error | ctpc_three_way=rejected | unrecorded | 2 |
| error | unrecorded | unrecorded | 2 |
| finding | ctpc_three_way=accepted | accepted | 2 |
| finding | unrecorded | accepted | 2 |
| invalid_finding | ctpc_three_way=needs_revision | accepted | 2 |
| invalid_finding | ctpc_three_way=rejected | accepted | 1 |
| invalid_finding | ctpc_three_way=rejected | rejected | 3 |
| invalid_finding | unrecorded | rejected | 3 |
| no_finding | ctpc_three_way=accepted | unrecorded | 1 |
| no_finding | ctpc_three_way=rejected | unrecorded | 11 |
| no_finding | unrecorded | unrecorded | 3 |

链路验证明确拒绝 6 例，无判定记录 19 例。原始检查项 trace_validation_accepted 缺失或未满足时都可能计入失败。

有 0 例记录了 pass_at 但闭环未通过。统计保留原值，仅按 closure_accepted 计算历史通过数。

## 超时记录

- cve-2026-39306-praisonai 的基线重试标记为 True，采用的基线退出码为 0。现存后续运行记录中 5/5 次返回 124，最终退出码为 124。
- cve-2026-44340-praisonai 的基线重试标记为 True，采用的基线退出码为 0。现存后续运行记录中 5/5 次返回 124，最终退出码为 124。
- cve-2026-45360-airflow 的基线重试标记为 True，采用的基线退出码为 0。现存后续运行记录中 0/0 次返回 124，最终退出码为 0。

## 未通过的检查项

同一样本可能缺少多项证据。运行错误也可能导致检查未通过，次数不能相加。

- `trace_validation_accepted` 23 例
- `ctpc_three_way_when_required` 19 例
- `final_finding` 17 例
- `ctpc_forced_when_required` 11 例
- `pipeline_error` 2 例

## 样本明细

基线四列依次为源、汇、入口、发现数。改写列仅核对最终 CTPC 验证响应中的标记。空缺用 — 表示。

| 样本 | 初判 | 基线 | 结果 | 历史通过 | 样例改写 | 三分验证 | 链路验证 | 未通过项 |
|---|---|---|---|---|---|---|---|---|
| cve-2024-36039-pymysql | propagation_gap | 1/4/1/0 | finding | True | 未见标记 | ctpc_three_way=accepted | accepted | — |
| cve-2025-1753-llama-index | propagation_gap | 2/4/1/0 | invalid_finding | False | 未见标记 | ctpc_three_way=rejected | accepted | ctpc_three_way_when_required |
| cve-2025-51480-onnx | propagation_gap | 1/4/1/0 | no_finding | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2025-54381-bentoml | insufficient_baseline_evidence | 0/0/1/0 | no_finding | False | — | unrecorded | unrecorded | final_finding, trace_validation_accepted |
| cve-2025-66040-spotipy | propagation_gap | 4/6/5/0 | invalid_finding | False | 未见标记 | ctpc_three_way=rejected | rejected | ctpc_three_way_when_required, trace_validation_accepted |
| cve-2025-67511-cai | propagation_gap | 3/52/3/0 | no_finding | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2025-67644-langgraph | not_repair_candidate | 2/2/1/1 | invalid_finding | False | — | unrecorded | rejected | trace_validation_accepted |
| cve-2025-67720-pyrofork | propagation_gap | 2/2/2/0 | invalid_finding | False | 未见标记 | ctpc_three_way=needs_revision | accepted | ctpc_three_way_when_required |
| cve-2025-68477-langflow | propagation_gap | 1/2/1/0 | no_finding | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2025-6853-langchain-chatchat | propagation_gap | 1/12/1/0 | invalid_finding | False | 未见标记 | ctpc_three_way=rejected | rejected | ctpc_three_way_when_required, trace_validation_accepted |
| cve-2026-23949-jaraco-context | propagation_gap | 2/3/2/0 | finding | True | 未见标记 | ctpc_three_way=accepted | accepted | — |
| cve-2026-24489-gakido | propagation_gap | 1/656/1/0 | no_finding | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2026-25580-pydantic-ai-slim | insufficient_baseline_evidence | 1/0/1/0 | no_finding | False | — | unrecorded | unrecorded | final_finding, trace_validation_accepted |
| cve-2026-33057-mesop | propagation_gap | 4/4/3/0 | no_finding | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2026-33155-deepdiff | propagation_gap | 7/12/4/0 | no_finding | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2026-39306-praisonai | propagation_gap | 2/4/3/0 | error | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2026-41140-poetry | propagation_gap | 1/6/1/0 | no_finding | False | 未见标记 | ctpc_three_way=accepted | unrecorded | final_finding, ctpc_forced_when_required, trace_validation_accepted |
| cve-2026-44017-docling | not_repair_candidate | 7/6/1/2 | finding | True | — | unrecorded | accepted | — |
| cve-2026-44023-docling-core | not_repair_candidate | 1/2/1/2 | invalid_finding | False | — | unrecorded | rejected | trace_validation_accepted |
| cve-2026-44340-praisonai | propagation_gap | 1/2/1/0 | error | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2026-4506-mindsql | propagation_gap | 1/4/1/0 | no_finding | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2026-45360-airflow | not_repair_candidate | 2/360/1/4 | finding | True | — | unrecorded | accepted | — |
| cve-2026-45370-python-utcp | — | 3/2/1/0 | error | — | — | unrecorded | unrecorded | pipeline_error |
| cve-2026-46345-compliance-trestle | propagation_gap | 2/10/2/0 | no_finding | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2026-46439-compliance-trestle | propagation_gap | 1/6/1/0 | no_finding | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2026-46606-glances | propagation_gap | 2/16/1/0 | invalid_finding | False | 未见标记 | ctpc_three_way=needs_revision | accepted | ctpc_three_way_when_required |
| cve-2026-47708-stata-mcp | propagation_gap | 1/30/1/0 | no_finding | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2026-47731-ait-core | — | 1/50/1/0 | error | — | — | unrecorded | unrecorded | pipeline_error |
| cve-2026-52830-fast-mcp-telegram | propagation_gap | 2/2/1/0 | no_finding | False | 未见标记 | ctpc_three_way=rejected | unrecorded | final_finding, ctpc_three_way_when_required, trace_validation_accepted |
| cve-2026-54785-gemini-bridge | insufficient_baseline_evidence | 1/0/1/0 | no_finding | False | — | unrecorded | unrecorded | final_finding, trace_validation_accepted |
| cve-2026-55403-datamodel-code-generator | not_repair_candidate | 2/4/1/1 | invalid_finding | False | — | unrecorded | rejected | trace_validation_accepted |
| cve-2026-57516-ray | propagation_gap | 1/4/1/0 | invalid_finding | False | 未见标记 | ctpc_three_way=rejected | rejected | ctpc_three_way_when_required, trace_validation_accepted |

## 逐例复核

下表取自最终报告的 inference_result 和 closure_validation，仅说明已记录的失败环节。CCEC 是本次运行选择的处理分支，候选列表为空不能证明数据集标签错误。

| 样本 | 最终状态 | 记录中的证据 |
|---|---|---|
| cve-2025-1753-llama-index | invalid_finding | 未通过的验证样例为 must-flow |
| cve-2025-51480-onnx | no_finding | 未通过的验证样例为 must-flow |
| cve-2025-54381-bentoml | no_finding | 基线证据不足，未启动修复 |
| cve-2025-66040-spotipy | invalid_finding | 未通过的验证样例为 must-flow。链路验证明确拒绝 |
| cve-2025-67511-cai | no_finding | 未通过的验证样例为 must-flow |
| cve-2025-67644-langgraph | invalid_finding | 未启动修复。链路验证明确拒绝 |
| cve-2025-67720-pyrofork | invalid_finding | 验证要求修订 |
| cve-2025-68477-langflow | no_finding | 未通过的验证样例为 must-flow |
| cve-2025-6853-langchain-chatchat | invalid_finding | 未通过的验证样例为 must-flow。链路验证明确拒绝 |
| cve-2026-24489-gakido | no_finding | 未通过的验证样例为 must-flow |
| cve-2026-25580-pydantic-ai-slim | no_finding | 基线证据不足，未启动修复 |
| cve-2026-33057-mesop | no_finding | 未通过的验证样例为 must-flow |
| cve-2026-33155-deepdiff | no_finding | 未通过的验证样例为 must-flow |
| cve-2026-39306-praisonai | error | 最终运行出错。验证拒绝，缺少样例明细 |
| cve-2026-41140-poetry | no_finding | 三分验证通过，最终运行未报告结果 |
| cve-2026-44023-docling-core | invalid_finding | 未启动修复。链路验证明确拒绝 |
| cve-2026-44340-praisonai | error | 最终运行出错。验证拒绝，缺少样例明细 |
| cve-2026-4506-mindsql | no_finding | 未通过的验证样例为 must-flow |
| cve-2026-46345-compliance-trestle | no_finding | 未通过的验证样例为 must-flow |
| cve-2026-46439-compliance-trestle | no_finding | 未通过的验证样例为 must-flow |
| cve-2026-46606-glances | invalid_finding | 验证要求修订 |
| cve-2026-47708-stata-mcp | no_finding | 未通过的验证样例为 must-flow |
| cve-2026-52830-fast-mcp-telegram | no_finding | 未通过的验证样例为 must-flow |
| cve-2026-54785-gemini-bridge | no_finding | 基线证据不足，未启动修复 |
| cve-2026-55403-datamodel-code-generator | invalid_finding | 未启动修复。链路验证明确拒绝 |
| cve-2026-57516-ray | invalid_finding | 未通过的验证样例为 must-flow。链路验证明确拒绝 |
