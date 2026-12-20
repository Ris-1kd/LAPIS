# LAPIS Benchmarks

`benchmarks/` stores the raw analyzer inputs. Keep this directory separate from
`cases/`, which stores LAPIS-generated evidence, contracts, validation reports,
and repaired analyzer runs.

## Layout

```text
benchmarks/
  connectivity_gap/
    <case_id>/
      source/
      poc/
      rules/
      manifest.json
      README.md

  propagation_gap/
    <case_id>/
      source/
      poc/
      rules/
      manifest.json
      README.md

  mixed_case/
    <case_id>/
      source/
      poc/
      rules/
      manifest.json
      README.md

  no_gap_control/
    <case_id>/
      source/
      poc/
      rules/
      manifest.json
      README.md
```

## Directory Meaning

```text
source/
  The analyzed project source code.

poc/
  Safe PoC or driver code used as the analysis entrypoint.

rules/
  YASA rule config files for source, sink, and entrypoint definitions.

manifest.json
  Machine-readable benchmark metadata.

README.md
  Human-readable case notes and reproduction commands.
```

## Gap Types

```text
connectivity_gap
  Call graph is incomplete. Repair branch: CCEC.

propagation_gap
  Call graph is basically reachable, but taint/value/access-path propagation is
  missing. Repair branch: CTPC.

mixed_case
  Both call graph connectivity and data propagation are missing. Repair order:
  CCEC first, then CTPC if the taint path is still broken.

no_gap_control
  Baseline YASA already reports the expected source-to-sink flow. Repair branch:
  no repair. These cases verify that LAPIS does not force unnecessary repair.
```

## Inventory Status

This directory contains 100 raw benchmark datasets, excluding the three
`_TEMPLATE_CASE` directories. A raw benchmark is an analyzer input snapshot;
it is not automatically a runnable LAPIS E2E case. Promotion requires a
verified `cases/<gap_type>/<case_id>/case.json`, baseline artifacts, and an
oracle-blind Evidence Pack.

Use `python3 -m lapis run-benchmark-end-to-end --help` for the manifest-driven
promotion and E2E entry point. Routing is evidence-driven: directory placement
is a declared label, not an instruction to force CCEC or CTPC when baseline
observations disagree.

## Verified Representative Cases

The following table lists representative cases with prior closed-loop work. It
is not the complete 100-dataset inventory.

| Gap type | Case | Repair branch | Notes |
| --- | --- | --- | --- |
| `connectivity_gap` | `cve-2024-27758-rpyc` | CCEC | LLM materializes the generated `__array__` function edge; YASA reports a complete trace without CTPC. |
| `connectivity_gap` | `cve-2023-24816-ipython` | CCEC | LLM materializes a rebound `_set_term_title` edge; YASA reports a complete trace without CTPC. |
| `connectivity_gap` | `cve-2023-43804-urllib3` | CCEC | Promoted from a raw benchmark; baseline has no finding and the repaired run reports a materialized source-to-sink trace. Semantic acceptance still requires an independent hidden oracle and minimal-edge review. |
| `propagation_gap` | `cve-2024-36039-pymysql` | CTPC | Candidates must be inferred from baseline facts. |
| `mixed_case` | `cve-2026-24486-python-multipart` | CCEC then CTPC | Candidates must be inferred from baseline facts. |
| `mixed_case` | `cve-2025-55156-pyload` | CCEC then CTPC | CCEC exposes the receiver method body; CTPC closes tuple/generator/string propagation. |
| `no_gap_control` | `cve-2023-4033-mlflow` | no repair | Correct-detection control; baseline YASA already reports the sink. |
| `no_gap_control` | `cve-2025-67644-langgraph` | no repair | Baseline finding and expected source/sink trace both validate. |
| `no_gap_control` | `cve-2026-44023-docling-core` | no repair | Baseline reports two findings; both traces match the expected endpoints. |
| `no_gap_control` | `cve-2026-55403-datamodel-code-generator` | no repair | Baseline finding and expected source/sink trace both validate. |

## Upload Checklist

For each benchmark case, upload:

```text
source/        project source snapshot
poc/           safe PoC / driver
rules/         YASA rule config
manifest.json  metadata required to run baseline scans
README.md      brief blind-run explanation and run commands
```

Do not place LAPIS-generated outputs here. Case-local evidence belongs under
`cases/<gap_type>/<case_id>/`; run artifacts and aggregate results belong under
`reports/`.
