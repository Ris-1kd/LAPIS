# LAPIS End-to-End Repair Report

- Blind case key: `aa52e653520fc94d`
- Predicted gap: `propagation_gap`
- Selected repair order: `['ctpc']`
- Final result: `finding`
- Oracle accessed: `False`

## Stages

- `baseline_rerun`: status=not_reported, result=no_finding
- `initial_diagnosis`: gate_status=candidate_fn, predicted_gap_type=propagation_gap, next_step=run_ctpc
- `llm_ctpc_generation`: model=deepseek-chat, schema_version=ctpc.v2, propagation_edges=1
- `ctpc_rerun`: ctpc_file=/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/ctpc-deepseek-blind-2026-12-13/jaraco-context-rerun-receiver/ctpc/ctpc.llm.json, status=reported, result=finding

## Artifacts

- `baseline_run`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/ctpc-deepseek-blind-2026-12-13/jaraco-context-rerun-receiver/runs/baseline_full_cve_report.json`
- `inference_evidence`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/ctpc-deepseek-blind-2026-12-13/jaraco-context-rerun-receiver/evidence/evidence_pack.json`
- `ctpc_file`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/ctpc-deepseek-blind-2026-12-13/jaraco-context-rerun-receiver/ctpc/ctpc.llm.json`
