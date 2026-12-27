# LAPIS End-to-End Repair Report

- Blind case key: `9ac48038351d93bc`
- Predicted gap: `connectivity_gap`
- Selected repair order: `[]`
- Final result: `finding`
- Raw analyzer result: `finding`
- Closed-loop accepted: `True`
- Closure failures: `[]`
- Oracle accessed: `False`

## Stages

- `baseline_prepared`: status=not_reported, result=no_finding
- `initial_diagnosis`: gate_status=candidate_fn, predicted_gap_type=connectivity_gap, next_step=defer
- `deferred_ccec_probe_admitted`: status=candidate_generation_only, reason=mixed_case_route; candidate still requires structural checks and LLM-B review
- `runtime_probe_ccec_routing`: status=admitted, reason=configured runtime witness with open source/sink corridor and no proven static path
- `pre_ccec_runtime_source_to_sink_probe`: status=accepted, accepted=True
- `llm_ccec_generation`: model=deepseek-chat, candidate_count=3
- `ccec_generation`: mode=hard, candidate_count=3, validation_status=accepted
- `ccec_llm_b_supported_subset`: status=accepted, retained_edge_count=2, dropped_edge_ids=['ccec-2']
- `ccec_llm_b_review`: status=accepted
- `post_ccec_rerun`: status=not_reported, result=no_finding
- `ccec_llm_b_review`: attempt=2, status=unknown
- `ccec_attempt`: attempt=2, status=llm_b_review_rejected
- `ccec_llm_b_review`: attempt=3, status=accepted
- `ccec_attempt`: attempt=3, feedback=llm_b_review_unknown, status=not_reported, result=no_finding
- `ccec_attempt`: attempt=4, status=duplicate_contract, duplicate_of_attempt=3
- `ccec_feedback_chain`: attempts_generated=4, attempts_executed=2, success=False, pass_at=None, termination_reason=duplicate_contract
- `post_ccec_rediagnosis`: predicted_gap_type=connectivity_gap, next_step=defer
- `runtime_source_to_sink_probe`: status=accepted, accepted=True
- `ctpc_gate`: status=admitted, reason=runtime_identity_path_joined_to_reviewed_consumed_ccec_and_post_ccec_sink
- `runtime_source_assignment_ctpc_edge`: status=matched_existing, edge_ids=['edge-source-assignment-call-result'], file=skops/io/_persist.py, line=148
- `ctpc_llm_b_review`: status=accepted
- `llm_ctpc_generation`: model=deepseek-chat, schema_version=ctpc.v2, propagation_edges=6
- `ctpc_rerun`: ctpc_file=/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ctpc/ctpc.llm.json, status=reported, result=finding
- `ctpc_attempt`: attempt=2, feedback=finding_trace_unverified, status=skipped_llm_b_review_rejected, result=None
- `ctpc_attempt`: attempt=3, feedback=llm_b_review_unknown, status=skipped_llm_b_review_rejected, result=None
- `ctpc_attempt`: attempt=4, feedback=llm_b_review_unknown, status=skipped_llm_b_review_rejected, result=None

## Artifacts

- `baseline_run`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/mixed-closed-loop-repair-v2-2026-12-24/runs/cve-2025-54412-skops/preparation/baseline_full_cve_report.json`
- `inference_evidence`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/evidence/evidence_pack.json`
- `pre_ccec_runtime_probe`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/evidence/runtime_path_probe.pre-ccec.json`
- `ccec_synthesis_prompt`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ccec/synthesis_prompt.txt`
- `ccec_llm_b_review`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ccec/llm_b_review.json`
- `ccec_candidates`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ccec/candidate_edges.llm-supported-subset.json`
- `ccec_validation`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ccec/validation.llm-supported-subset.json`
- `post_ccec_run`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/runs/post-ccec_full_cve_report.json`
- `ccec_llm_b_review_attempt_2`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ccec/llm_b_review.attempt-2.json`
- `ccec_llm_b_review_attempt_3`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ccec/llm_b_review.attempt-3.json`
- `ccec_attempt_3`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ccec/candidate_edges.attempt-3.json`
- `ccec_feedback_chain`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ccec/feedback_chain.json`
- `post_ccec_diagnosis`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/evidence/post_ccec_gap_diagnosis.json`
- `runtime_path_probe`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/evidence/runtime_path_probe.json`
- `ctpc_llm_b_review`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ctpc/llm_b_review.json`
- `ctpc_file`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ctpc/ctpc.llm.json`
- `ctpc_llm_b_review_attempt_2`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ctpc/llm_b_review.attempt-2.json`
- `ctpc_llm_b_review_attempt_3`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ctpc/llm_b_review.attempt-3.json`
- `ctpc_llm_b_review_attempt_4`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/ctpc/llm_b_review.attempt-4.json`
- `closure_validation`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/trace_validation.json`
- `final_run`: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/runs/post-ccec-ctpc_full_cve_report.json`
