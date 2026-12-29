# LAPIS End-to-End Repair Report

- Blind case key: `54b54b6888b92c99`
- Predicted gap: `connectivity_gap`
- Selected repair order: `['ccec']`
- Final result: `finding`
- Raw analyzer result: `finding`
- Closed-loop accepted: `True`
- Closure failures: `[]`
- Oracle accessed: `False`

## Stages

- `static_poc_lifecycle_driver`: status=accepted_static_driver, evidence_kind=explicit_poc_source_return_to_sink_receiver, entrypoint={'file': 'poc/safe_lifecycle_bridge.py', 'function': 'cve_2024_32982_lifecycle_bridge', 'line': 13, 'end_line': 20}, run_configuration_adjustment={'removed_independent_sink_entrypoints': 1, 'reason': 'the checked-in PoC driver directly calls the configured sink method on the exact response returned by the configured source method'}, runtime_execution_claimed=False
- `baseline_rerun`: status=not_reported, result=no_finding
- `initial_diagnosis`: gate_status=candidate_fn, predicted_gap_type=connectivity_gap, next_step=run_ccec
- `llm_ccec_generation`: model=deepseek-chat, candidate_count=0
- `static_path_missing_call_edges`: status=materialized, edge_ids=['static-path-call-110-ASGIFileResponse']
- `ccec_generation`: mode=deferred, candidate_count=1, validation_status=accepted
- `ccec_llm_b_review`: status=accepted
- `post_ccec_rerun`: status=reported, result=finding
- `ccec_feedback_chain`: attempts_generated=1, attempts_executed=1, success=True, pass_at=1, termination_reason=finding_recovered
- `post_ccec_rediagnosis`: predicted_gap_type=no_gap_control, next_step=stop
- `ctpc_gate`: status=skipped, reason=ccec_finding_and_trace_accepted

## Artifacts

- `baseline_run`: `/home/unszzz/work/lapis-main-current-20261229/LAPIS-Experiments/reports/litestar-static-driver-retest-20261229-round3/run/e2e/runs/baseline_full_cve_report.json`
- `inference_evidence`: `/home/unszzz/work/lapis-main-current-20261229/LAPIS-Experiments/reports/litestar-static-driver-retest-20261229-round3/run/e2e/evidence/evidence_pack.json`
- `ccec_synthesis_prompt`: `/home/unszzz/work/lapis-main-current-20261229/LAPIS-Experiments/reports/litestar-static-driver-retest-20261229-round3/run/e2e/ccec/synthesis_prompt.txt`
- `ccec_llm_b_review`: `/home/unszzz/work/lapis-main-current-20261229/LAPIS-Experiments/reports/litestar-static-driver-retest-20261229-round3/run/e2e/ccec/llm_b_review.json`
- `ccec_review_evidence`: `/home/unszzz/work/lapis-main-current-20261229/LAPIS-Experiments/reports/litestar-static-driver-retest-20261229-round3/run/e2e/evidence/evidence_pack.json`
- `ccec_candidates`: `/home/unszzz/work/lapis-main-current-20261229/LAPIS-Experiments/reports/litestar-static-driver-retest-20261229-round3/run/e2e/ccec/candidate_edges.llm.json`
- `ccec_validation`: `/home/unszzz/work/lapis-main-current-20261229/LAPIS-Experiments/reports/litestar-static-driver-retest-20261229-round3/run/e2e/ccec/validation_report.json`
- `post_ccec_run`: `/home/unszzz/work/lapis-main-current-20261229/LAPIS-Experiments/reports/litestar-static-driver-retest-20261229-round3/run/e2e/runs/post-ccec_full_cve_report.json`
- `ccec_feedback_chain`: `/home/unszzz/work/lapis-main-current-20261229/LAPIS-Experiments/reports/litestar-static-driver-retest-20261229-round3/run/e2e/ccec/feedback_chain.json`
- `post_ccec_diagnosis`: `/home/unszzz/work/lapis-main-current-20261229/LAPIS-Experiments/reports/litestar-static-driver-retest-20261229-round3/run/e2e/evidence/post_ccec_gap_diagnosis.json`
- `closure_validation`: `/home/unszzz/work/lapis-main-current-20261229/LAPIS-Experiments/reports/litestar-static-driver-retest-20261229-round3/run/e2e/trace_validation.json`
- `final_run`: `/home/unszzz/work/lapis-main-current-20261229/LAPIS-Experiments/reports/litestar-static-driver-retest-20261229-round3/run/e2e/runs/post-ccec_full_cve_report.json`
