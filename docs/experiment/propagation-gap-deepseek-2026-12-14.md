# Propagation-gap DeepSeek 盲测报告（32 cases）

本报告由每个 case 的 `end_to_end_report.json` 自动汇总；盲测阶段未读取 benchmark manifest 的正确答案字段，`oracle_accessed=false`。

## 总体结果

- 逻辑 case 数：32（其中 29 个生成了 e2e artifact，3 个在基线扫描阶段超时）
- closure accepted：2
- final_result：{'finding': 2, 'no_finding': 20, 'invalid_finding': 7, 'infrastructure_timeout': 3}
- 预测类别：{'propagation_gap': 17, 'not_repair_candidate': 11, 'connectivity_gap': 1, None: 3}

## 失败原因统计

- `trace_validation_accepted`：23
- `final_finding`：20
- `ctpc_three_way_when_required`：16
- `ctpc_forced_when_required`：8
- `baseline_scan_timeout_before_scan_summary`：3
- `ccec_materialized_when_required`：1
- `ccec_three_way_when_required`：1

## Case 明细

| case | 预测类别 | 基线 S/Sink/EP/F | final | closure | 失败原因 |
|---|---|---:|---|---|---|
| `cve-2024-36039-pymysql` | `propagation_gap` | 1/4/1/0 | `finding` | `True` | - |
| `cve-2025-1753-llama-index` | `not_repair_candidate` | 0/0/0/0 | `no_finding` | `False` | final_finding, trace_validation_accepted |
| `cve-2025-51480-onnx` | `not_repair_candidate` | 0/0/0/0 | `no_finding` | `False` | final_finding, trace_validation_accepted |
| `cve-2025-54381-bentoml` | `not_repair_candidate` | 0/0/1/0 | `no_finding` | `False` | final_finding, trace_validation_accepted |
| `cve-2025-66040-spotipy` | `not_repair_candidate` | 0/0/0/0 | `no_finding` | `False` | final_finding, trace_validation_accepted |
| `cve-2025-67511-cai` | `not_repair_candidate` | 0/0/0/0 | `no_finding` | `False` | final_finding, trace_validation_accepted |
| `cve-2025-67644-langgraph` | `not_repair_candidate` | 2/2/1/1 | `invalid_finding` | `False` | trace_validation_accepted |
| `cve-2025-67720-pyrofork` | `propagation_gap` | 2/2/2/0 | `invalid_finding` | `False` | ctpc_three_way_when_required |
| `cve-2025-68477-langflow` | `propagation_gap` | 1/2/1/0 | `no_finding` | `False` | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| `cve-2025-6853-langchain-chatchat` | `propagation_gap` | 1/12/1/0 | `invalid_finding` | `False` | ctpc_three_way_when_required |
| `cve-2026-23949-jaraco-context` | `propagation_gap` | 2/3/2/0 | `invalid_finding` | `False` | ctpc_three_way_when_required |
| `cve-2026-24489-gakido` | `propagation_gap` | 1/656/1/0 | `no_finding` | `False` | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| `cve-2026-25580-pydantic-ai-slim` | `connectivity_gap` | 1/0/1/0 | `no_finding` | `False` | final_finding, ccec_materialized_when_required, ccec_three_way_when_required, trace_validation_accepted |
| `cve-2026-33057-mesop` | `propagation_gap` | 4/4/3/0 | `no_finding` | `False` | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| `cve-2026-33155-deepdiff` | `propagation_gap` | 7/12/4/0 | `no_finding` | `False` | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| `cve-2026-41140-poetry` | `propagation_gap` | 1/6/1/0 | `no_finding` | `False` | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| `cve-2026-44017-docling` | `not_repair_candidate` | 7/6/1/2 | `finding` | `True` | - |
| `cve-2026-44023-docling-core` | `not_repair_candidate` | 1/2/1/2 | `invalid_finding` | `False` | trace_validation_accepted |
| `cve-2026-4506-mindsql` | `propagation_gap` | 1/4/1/0 | `no_finding` | `False` | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| `cve-2026-45370-python-utcp` | `propagation_gap` | 3/2/1/0 | `no_finding` | `False` | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| `cve-2026-46345-compliance-trestle` | `propagation_gap` | 2/10/2/0 | `no_finding` | `False` | final_finding, ctpc_three_way_when_required, trace_validation_accepted |
| `cve-2026-46439-compliance-trestle` | `propagation_gap` | 1/6/1/0 | `no_finding` | `False` | final_finding, ctpc_three_way_when_required, trace_validation_accepted |
| `cve-2026-46606-glances` | `propagation_gap` | 2/16/1/0 | `invalid_finding` | `False` | ctpc_three_way_when_required |
| `cve-2026-47708-stata-mcp` | `propagation_gap` | 1/30/1/0 | `no_finding` | `False` | final_finding, ctpc_three_way_when_required, trace_validation_accepted |
| `cve-2026-47731-ait-core` | `propagation_gap` | 1/50/1/0 | `no_finding` | `False` | final_finding, ctpc_forced_when_required, ctpc_three_way_when_required, trace_validation_accepted |
| `cve-2026-52830-fast-mcp-telegram` | `not_repair_candidate` | 0/0/0/0 | `no_finding` | `False` | final_finding, trace_validation_accepted |
| `cve-2026-54785-gemini-bridge` | `not_repair_candidate` | 0/0/0/0 | `no_finding` | `False` | final_finding, trace_validation_accepted |
| `cve-2026-55403-datamodel-code-generator` | `not_repair_candidate` | 0/0/0/0 | `no_finding` | `False` | final_finding, trace_validation_accepted |
| `cve-2026-57516-ray` | `propagation_gap` | 1/4/1/0 | `invalid_finding` | `False` | ctpc_three_way_when_required, trace_validation_accepted |
| `cve-2026-39306-praisonai` | `None` | 0/0/0/0 | `infrastructure_timeout` | `False` | baseline_scan_timeout_before_scan_summary |
| `cve-2026-44340-praisonai` | `None` | 0/0/0/0 | `infrastructure_timeout` | `False` | baseline_scan_timeout_before_scan_summary |
| `cve-2026-45360-airflow` | `None` | 0/0/0/0 | `infrastructure_timeout` | `False` | baseline_scan_timeout_before_scan_summary |

## 诊断与修复动作

1. `final_result=no_finding` 且基线 source/sink/entrypoint 均为 0：优先检查 rule scope、入口文件是否被 staging、以及 YASA 是否成功解析；这不是 CTPC 验证失败。
2. `ctpc_three_way_when_required`：说明 CTPC 契约没有通过三分验证，需依据 evidence pack 修正 call-edge/argument mapping，不能把 finding 强行视为通过。
3. `ccec_materialized_when_required`：说明 CCEC 没有物化有效 receiver/callee，需修正候选边契约或重新分类为 propagation。
4. `final_result=invalid_finding`：虽有 finding，但 trace validation/三分验证未接受，仍计为失败。

本轮还修复了 YASA 启动器：使用 `node -r tsx/cjs`，避免长批量中 `npx tsx` 的 EPERM IPC 管道故障。
