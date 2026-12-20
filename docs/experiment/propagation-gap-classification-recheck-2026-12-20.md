# propagation_gap 分类硬门槛复核（2026-12-20）

对 `propagation-30-latest-20261219` 的 30 个案例，用已保存的 `initial_evidence_gate.json` 离线重跑当前分类器；benchmark category 仅作事后对照，未作为诊断输入。逐例数据见 [classification-recheck-2026-12-20.json](../../LAPIS-Experiments/reports/propagation-30-latest-20261219/classification-recheck-2026-12-20.json)。

## 结果

| 新分类结果 | 数量 |
|---|---:|
| `propagation_gap` / 路由 CTPC | 20 |
| `connectivity_gap` / 路由 CCEC | 0 |
| `inconclusive` / 暂缓分类 | 2 |
| `insufficient_baseline_evidence` | 3 |
| `no_gap_control`（baseline 已有 finding） | 3 |
| 无 gate 产物，无法重算 | 2 |

因此，当前加强版分类器把 20 例路由到 CTPC。另 3 例 baseline 已报告 finding，3 例 baseline 证据不足，2 例因 baseline 没命中 sink 且缺少足够的 source-rooted 缺边证据而暂缓。两个 PraisonAI 案例没有 gate 产物。

三个 baseline 已报告的案例是 `cve-2025-67644-langgraph`、`cve-2026-44023-docling-core` 和 `cve-2026-55403-datamodel-code-generator`；对当前 checkout 的实际 baseline 来说，停止修复是合理的，但它们和数据集原类别不同，应单独审查版本/规则是否变化。三个 baseline 证据不足案例为 `cve-2024-36039-pymysql`、`cve-2025-1753-llama-index`、`cve-2025-54381-bentoml`。两个无 gate 产物案例 `cve-2026-39306-praisonai`、`cve-2026-44340-praisonai` 在 suite 中因旧 baseline 产物保护而报错。

CTPC 的 fallback 不是仅凭 `call_context_reachable` 放行：还要求 source/sink 命中，并且没有 source-rooted 缺边候选或 path-relevant symbolic call。显式未锚定的 corridor 仍会阻止 CTPC。20 个 CTPC 路由与 benchmark 类别相符；2 个暂缓案例保留为未决状态，不强行路由。还需用完整端到端复测和 oracle 评估确认这些路由是否对应真实漏洞路径。

复核确认上述 3 个 `no_gap_control` 案例的 baseline finding 均存在，且 source/sink trace gate 均接受。随后将这 3 个 raw benchmark 目录和 manifest 从 `propagation_gap/CTPC` 改为 `no_gap_control/no_repair`。因此本报告是重分类前对原 30 例的诊断快照；当前库存为 27 个 propagation_gap、31 个 no_gap_control，见[更新后的库存表](benchmark-inventory-2026-12-14.md)。
