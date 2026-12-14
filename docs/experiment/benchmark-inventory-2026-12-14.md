# Benchmark inventory (2026-12-14)

This table is generated from the current `LAPIS-Experiments/benchmarks` tree.
Template directories are excluded. `safe` is the legacy manifest spelling for
`no_gap_control` and is normalized only for reporting; the raw manifest is not
silently changed.

| Category | Real datasets | Blind route |
|---|---:|---|
| `connectivity_gap` | 19 | CCEC |
| `propagation_gap` | 34 | CTPC |
| `mixed_case` | 23 | CCEC → CTPC |
| `no_gap_control` | 24 | baseline/no repair |
| **Total** | **100** | |

The two reclassified cases are `cve-2026-44017-docling` and
`cve-2026-45360-airflow`; they now live under `propagation_gap` and are routed
to CTPC. The remaining 24 physical `no_gap_control` directories include 23
legacy `gap_type: safe` manifests and one explicit `no_gap_control` manifest.

For experiment statistics, normalize `safe` to `no_gap_control` and use the
manifest/route field rather than counting `cases/` entries a second time.
