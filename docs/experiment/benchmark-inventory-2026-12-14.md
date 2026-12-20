# Benchmark inventory (rechecked 2026-12-20)

This table is generated from the current `LAPIS-Experiments/benchmarks` tree.
Template directories are excluded. `safe` is the legacy manifest spelling for
`no_gap_control` and is normalized only for reporting; the raw manifest is not
silently changed.

| Category | Real datasets | Blind route |
|---|---:|---|
| `connectivity_gap` | 20 | CCEC |
| `propagation_gap` | 27 | CTPC |
| `mixed_case` | 22 | CCEC → CTPC |
| `no_gap_control` | 31 | baseline/no repair |
| **Total** | **100** | |

The cases `cve-2026-44017-docling` and `cve-2026-45360-airflow` remain in
`propagation_gap`. On 2026-12-20, three propagation cases with baseline findings
and validated expected source-to-sink traces were reclassified as
`no_gap_control`: `cve-2025-67644-langgraph`,
`cve-2026-44023-docling-core`, and
`cve-2026-55403-datamodel-code-generator`.

The 31 physical `no_gap_control` directories contain 23 legacy
`gap_type: safe` manifests and 8 explicit `gap_type: no_gap_control`
manifests. The three reclassified cases are included in the explicit group.

For experiment statistics, normalize `safe` to `no_gap_control` and use the
manifest/route field rather than counting `cases/` entries a second time.
