# LAPIS-Experiments

LAPIS-Experiments stores reproducible assets for evaluating LAPIS-Core.

## Layout

```text
benchmarks/
  Raw analyzer inputs grouped by the three repair classes:
    connectivity_gap/
    propagation_gap/
    mixed_case/
  Each benchmark case contains source/, poc/, rules/, manifest.json, README.md.

cases/
  LAPIS case metadata and generated experiment artifacts grouped by gap type:
    connectivity_gap/
    propagation_gap/
    mixed_case/
    control/

rules/
  YASA and other analyzer rules used by experiments.

runs/
  Baseline and LAPIS-enhanced analyzer outputs.

evidence/
  Generated Evidence Pack files.

reports/
  Human-readable experiment reports and tables.
```

## Current Validation Scope

The repository currently contains 100 real benchmark datasets (excluding
templates and non-dataset directories) and 12 promoted/runnable cases. The two counts
must not be treated as equivalent: batch E2E commands discover `case.json`
under `cases/`, not every raw benchmark directory.

The runnable representative cases are:

```text
connectivity_gap:
  CVE-2024-27758 / RPyC
  CVE-2023-24816 / IPython
  CVE-2023-43804 / urllib3

propagation_gap:
  CVE-2024-36039 / PyMySQL

mixed_case:
  CVE-2026-24486 / python-multipart
  CVE-2025-55156 / pyLoad

control:
  CVE-2023-4033 / MLflow
```

Validation status:

| Gap class | Representative cases already exercised | New raw-benchmark promotion exercised |
|---|---|---|
| `connectivity_gap` | RPyC, IPython | urllib3 |
| `propagation_gap` | PyMySQL | not yet repeated on a new raw-only benchmark |
| `mixed_case` | python-multipart, pyLoad | not yet repeated on a new raw-only benchmark |
| `no_gap_control` | MLflow | not yet repeated on a new raw-only benchmark |

This means all four routing branches have representative case results, while
manifest-driven promotion and blind E2E execution have not yet been validated
across all 100 raw datasets.

Manifest-driven blind-run results (representative orchestration checks, not a
claim that all 100 cases are semantically repaired):

| Declared class | Raw benchmark | Observed route | Result |
|---|---|---|---|
| `connectivity_gap` | `cve-2023-43804-urllib3` | CCEC | Materialized run reports a trace; oracle/minimal-edge review remains required. |
| `propagation_gap` | `cve-2025-68477-langflow` | CTPC | `ctpc.v2` and post-CTPC completed; no final finding. |
| `mixed_case` | `cve-2023-5752-pip` | CCEC then re-diagnosis | Post-CCEC still diagnosed connectivity, so CTPC was not forced. |
| `no_gap_control` | `cve-2026-46556-flaskbb` | stop | Baseline reported and no repair was generated. |

These rows validate orchestration coverage, not universal repair success.

## Benchmarks vs Cases

```text
benchmarks/
  Inputs uploaded by dataset maintainers:
    source/   analyzed project source
    poc/      safe PoC / driver
    rules/    YASA rule config

cases/
  LAPIS experiment metadata and outputs:
    case.json
    evidence/
    ccec/
    ctpc/
    llm/
    validation/
    repaired-runs/
```

When adding a new CVE dataset, upload raw files to `benchmarks/<gap_type>/<case_id>/`
first. Then create or update `cases/<gap_type>/<case_id>/case.json` to point to
that benchmark input.

The benchmark inventory and the runnable case inventory are intentionally
separate. A benchmark is runnable by the E2E commands only after its `case.json`
has been created and its manifest paths, rule checker ID, source, sink, and
entrypoint have been verified. `run-end-to-end-cases` discovers `case.json`
files under `cases/`; it does not run every directory under `benchmarks/`
automatically.

For example, run the urllib3 baseline before enabling LLM repair:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis run-yasa-case \
  --tool-dir LAPIS-Tool \
  --case LAPIS-Experiments/cases/connectivity_gap/cve-2023-43804-urllib3/case.json \
  --out-dir LAPIS-Experiments/reports/urllib3-cve-2023-43804/baseline \
  --uast-sdk-path external-tools/YASA-Engine-upstream/uast4py-linux-amd64 \
  --checker-ids taint_flow_python_input \
  --label baseline \
  --dump-cg
```

After the baseline succeeds, use `run-end-to-end-case --llm-auto` with the
same case and checker ID. First build the oracle-blind evidence pack from the
baseline artifacts and source anchors:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis build-evidence \
  --case LAPIS-Experiments/cases/connectivity_gap/cve-2023-43804-urllib3/case.json \
  --out LAPIS-Experiments/cases/connectivity_gap/cve-2023-43804-urllib3/evidence/evidence_pack.json

PYTHONPATH=LAPIS-Core/src python3 -m lapis run-end-to-end-case \
  --tool-dir LAPIS-Tool \
  --case LAPIS-Experiments/cases/connectivity_gap/cve-2023-43804-urllib3/case.json \
  --out-dir LAPIS-Experiments/reports/urllib3-cve-2023-43804/e2e-gpt-5 \
  --uast-sdk-path external-tools/YASA-Engine-upstream/uast4py-linux-amd64 \
  --checker-ids taint_flow_python_input \
  --llm-auto \
  --model gpt-5
```

Keep generated runs and reports outside `benchmarks/`. The current E2E runner
does not implicitly run `build-evidence`; omitting this preparation can cause a
connectivity case whose sink is absent from the baseline to be classified as a
true negative.

## Interpreting Completion

An automation run is mechanically complete when baseline, diagnosis, contract
generation (if required), validation, repaired analysis, and final evaluation
all finish. A repair is consumed only when the repaired report records CCEC or
CTPC matches and the expected analyzer progress (for example, baseline
`no_finding` to post-CCEC `finding`).

`reported_without_oracle` means that YASA produced a finding but no independent
hidden oracle was supplied. It is not equivalent to semantic ground-truth
validation. Publication-grade acceptance additionally requires a hidden oracle,
minimal-contract review, duplicate-finding review, and must-flow / must-not-flow
/ must-kill validation.

## Blind run versus correctness evaluation

`run-benchmark-suite` is the oracle-blind inference stage. It may use only the
benchmark manifest, source tree, rules, and analyzer evidence. Hidden expected
chains are introduced only after the inference report has been frozen and its
SHA-256 digest recorded:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis evaluate-frozen-suite \
  --suite LAPIS-Experiments/reports/full-blind-suite \
  --oracle-root /path/to/hidden-oracles \
  --out-dir LAPIS-Experiments/reports/full-blind-suite-evaluation
```

This separation is required for a publication-grade result. A finding without
an accepted trace or without an independent oracle comparison is reported as a
mechanical result, not as proof that the inferred source-to-sink chain is
correct.
