# no_gap_control：DeepSeek 首轮盲测汇总（2026-12-14）

> 本报告由当前 benchmark manifest、fresh YASA/DeepSeek 运行报告和修正规则 probe 汇总生成；不读取 hidden oracle。旧版 Excel 不参与统计。

## 统计口径

| 项目 | 数值 |
|---|---:|
| 逻辑 case 数 | 26 |
| 已有 closure 通过证据 | 26 |
| 未通过 | 0 |
| CCEC/CTPC 执行 | 0（no-gap control 不应修复） |
| oracle_accessed=false | 全部 |

## 验收条件

每个 no-gap case 必须由原始 YASA 直接产生 finding，并同时满足 source/sink trace 合法、`trace_validation.accepted=true`；不调用 CCEC/CTPC。

## Case 明细

| Case | Initial/Effective | Baseline | Final | Closure | Trace | 修复/说明 |
|---|---|---|---|---|---|---|
| `cve-2023-4033-mlflow` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2025-10950-ml-logger` | `not_repair_candidate` / `no_gap_control` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2025-10952-ml-logger` | `not_repair_candidate` / `no_gap_control` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2025-14931-smolagents` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2025-1793-llama-index` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2025-49089-moneyprinterturbo` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2025-55013-assemblyline-service-client` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2025-67729-lmdeploy` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2025-67895-airflow-edge3` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-10108-xiaomusic` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-11529-mysql-mcp-server` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-22607-fickling` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-22609-fickling` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-23877-swingmusic` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-2970-datapizza-ai` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-31072-apscheduler` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-42080-pptagent` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-42196-django-s3file` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-45568-zrok` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-46338-pymdown-extensions` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-46556-flaskbb` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-46607-glances` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-47103-python-statemachine` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-48818-starlette` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-49853-tornado` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |
| `cve-2026-52726-dulwich` | `not_repair_candidate` / `not_repair_candidate` | `finding` | `finding` | `true` | `true` | 原始 YASA 直接 finding |

## 解释与边界

- `finding` 表示原始 YASA 在未注入 CCEC/CTPC 时产生 finding。
- `closure=true` 表示当前机械 gate 和 trace 检查通过，不等同于 hidden-oracle 语义真值。
- docling、airflow 已重新归类为 `propagation_gap`，不计入本 no-gap 报告。
- 两个 ml-logger 因 baseline 已直接 finding，归入 no-gap control。
- 最终论文结果仍需执行 post-freeze hidden-oracle 对照。
