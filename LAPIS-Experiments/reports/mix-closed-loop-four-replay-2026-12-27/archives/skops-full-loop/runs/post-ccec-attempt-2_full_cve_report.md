# LAPIS Full-CVE YASA Report

- Label: `post-ccec-attempt-2`
- Case: `None`
- Status: `not_reported`
- Result: `no_finding`
- Return code: `0`
- Tool: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Tool`
- Source path: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/mixed-closed-loop-repair-v2-2026-12-24/promoted/cve-2025-54412-skops/dataset`
- Entry binding: `not_applicable`
- Rule: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/mixed-closed-loop-repair-v2-2026-12-24/promoted/cve-2025-54412-skops/normalized-rules/final-sink-only.json`
- CTPC: `None`
- Report dir: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/runs/post-ccec-attempt-2`

## Summary

- Findings: `0`
- Sources marked: `4`
- Sinks matched: `4`
- Entry points: `19`
- Files analyzed: `12`
- Lines analyzed: `2383`

## Trace Quality

- Trace status: `no_finding_trace`
- CCEC virtual sink: `False`
- CTPC fact trace: `False`
- FACT TRACE GAP: `False`
- Needs CTPC: `False`
- Needs trace review: `False`

## Contract Consumption

- CCEC status: `materialized_call_edge_consumed`
- CCEC candidate edges: `1`
- CCEC materialized matches: `1`
- CCEC verified distinct materialized edges: `1`
- CCEC checker matches: `4`
- Post-CCEC source+sink reached: `True`
- CTPC status: `not_provided`
- CTPC rules: `0`
- CTPC forced findings: `0`

## Interpretation

This is a full original-CVE run. A finding here is evidence that the enhanced analyzer connected the case entrypoint, interprocedural execution context, CTPC access-path facts, and final sink rule on the original dataset.

## Ordered Source-To-Sink Chain

```text
Step 0: SOURCE skops/io/_persist.py:148  schema = json.loads(input_zip.read("schema.json")) [case.source]
Step 1: ARG PASS skops/io/_general.py:629  def _construct(self): [ccec-1]
Step 2: CCEC GUARD skops/io/_audit.py:165  self._constructed = self._construct() [ccec-1]
Step 3: SINK skops/io/_general.py:632  return op(*attrs) [case.sink]
```

## Reconstructed CCEC Chain

```text
source: skops/io/_persist.py:148  schema = json.loads(input_zip.read("schema.json"))
CCEC edge 1: ccec-1
  from: skops.io._audit.Node.construct
  at: skops/io/_audit.py:165:construct:self._construct()
  to: skops.io._general._construct#line_629
  calleeKind: real_function
  evidence: skops/io/_audit.py:165  self._construct()  [ast_control_flow_guard]
  evidence: skops/io/_general.py:629  def _construct(self):  [baseline_diagnostic]
  effect: add_call_edge skops.io._audit.Node.construct -> skops.io._general._construct#line_629 at self._construct()
sink: skops/io/_general.py:632  return op(*attrs)
```

## Next Debug Target

The local CTPC validation may still pass while the full CVE run does not report. That means the remaining gap is in full-program execution context, cross-function fact propagation, receiver/argument binding, or final sink reachability.
