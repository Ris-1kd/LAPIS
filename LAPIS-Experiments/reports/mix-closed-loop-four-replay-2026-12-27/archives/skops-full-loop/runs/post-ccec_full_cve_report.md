# LAPIS Full-CVE YASA Report

- Label: `post-ccec`
- Case: `None`
- Status: `not_reported`
- Result: `no_finding`
- Return code: `0`
- Tool: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Tool`
- Source path: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/mixed-closed-loop-repair-v2-2026-12-24/promoted/cve-2025-54412-skops/dataset`
- Entry binding: `not_applicable`
- Rule: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/mixed-closed-loop-repair-v2-2026-12-24/promoted/cve-2025-54412-skops/normalized-rules/final-sink-only.json`
- CTPC: `None`
- Report dir: `/home/ubuntu/llm-yasa-repair/LAPIS-Project/LAPIS-Experiments/reports/pr12-local-closure-rehearsal/cve-2025-54412-skops/runs/post-ccec`

## Summary

- Findings: `0`
- Sources marked: `4`
- Sinks matched: `8`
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

- CCEC status: `unreliable_application`
- CCEC candidate edges: `2`
- CCEC materialized matches: `5`
- CCEC verified distinct materialized edges: `2`
- CCEC checker matches: `8`
- Post-CCEC source+sink reached: `True`
- CTPC status: `not_provided`
- CTPC rules: `0`
- CTPC forced findings: `0`

## Interpretation

This is a full original-CVE run. A finding here is evidence that the enhanced analyzer connected the case entrypoint, interprocedural execution context, CTPC access-path facts, and final sink rule on the original dataset.

## Ordered Source-To-Sink Chain

```text
Step 0: SOURCE skops/io/_persist.py:148  schema = json.loads(input_zip.read("schema.json")) [case.source]
Step 1: CTPC VAR PASS skops/io/_general.py:276  _, _, (func, args, kwds, namespace) = obj.__reduce__() [ctpc-intra-function-scan]
Step 2: CTPC VAR PASS skops/io/_general.py:312  args = self.children["args"].construct() [ctpc-intra-function-scan]
Step 3: SINK skops/io/_general.py:632  return op(*attrs) [case.sink]
```

## Reconstructed CCEC Chain

```text
source: skops/io/_persist.py:148  schema = json.loads(input_zip.read("schema.json"))
sink: skops/io/_general.py:632  return op(*attrs)
```

## Next Debug Target

The local CTPC validation may still pass while the full CVE run does not report. That means the remaining gap is in full-program execution context, cross-function fact propagation, receiver/argument binding, or final sink reachability.
