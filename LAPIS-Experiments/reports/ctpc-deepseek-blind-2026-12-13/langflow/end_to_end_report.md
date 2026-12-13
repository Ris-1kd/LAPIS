# LAPIS End-to-End Repair Report

- Blind case key: `1ac841917b964812`
- Predicted gap: `propagation_gap`
- Selected repair order: `['ctpc']`
- Final result: `no_finding`
- Oracle accessed: `False`

## Stages

- `baseline_rerun`: status=not_reported, result=no_finding
- `initial_diagnosis`: gate_status=candidate_fn, predicted_gap_type=propagation_gap, next_step=run_ctpc
- `llm_ctpc_generation`: model=deepseek-chat, schema_version=ctpc.v2, propagation_edges=2
- `ctpc_rerun`: ctpc_file=/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/ctpc-deepseek-blind-2026-12-13/langflow/ctpc/ctpc.llm.json, status=not_reported, result=no_finding
- `ctpc_attempt`: attempt=2, feedback=intermediate_fact_gap, status=not_reported, result=no_finding
- `ctpc_attempt`: attempt=3, feedback=intermediate_fact_gap, status=not_reported, result=no_finding

## Artifacts

- `baseline_run`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/ctpc-deepseek-blind-2026-12-13/langflow/runs/baseline_full_cve_report.json`
- `inference_evidence`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/ctpc-deepseek-blind-2026-12-13/langflow/evidence/evidence_pack.json`
- `ctpc_file`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/ctpc-deepseek-blind-2026-12-13/langflow/ctpc/ctpc.llm.json`
- `ctpc_attempt_2`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/ctpc-deepseek-blind-2026-12-13/langflow/ctpc/ctpc.attempt-2.json`
- `ctpc_attempt_3`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/ctpc-deepseek-blind-2026-12-13/langflow/ctpc/ctpc.attempt-3.json`
