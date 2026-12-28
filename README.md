# LAPIS

LAPIS is the workspace for the new access-path propagation gap research line.

## Layout

```text
LAPIS-Core/
  Reusable tool implementation for locating access-path propagation gaps,
  building evidence packs, ranking candidate edges, and validating contracts.

LAPIS-Experiments/
  Experiment assets: case configs, YASA rules, baseline outputs, generated
  evidence packs, validation cases, and reports.

LAPIS-Tool/
  LAPIS-modified YASA tool tree. This is where CTPC loading, guarded
  access-path propagation, and YASA-in-the-loop validation hooks will be added.

docs/
  Project-level methodology, dataset classification, and verification reports.

paper-experiments/
  Paper-facing table templates, metric definitions, and future aggregation
  scripts for final evaluation results.

external-tools/
  Local-only ignored directory for external baselines such as original YASA.
  This directory is useful for experiments but is not committed.
```

`YASA-Engine-upstream` remains the untouched baseline. LAPIS-specific YASA
changes should be made in `LAPIS-Tool`, not in the upstream folder.

See [docs/README.md](docs/README.md) for the organized LAPIS research
documentation index.

See [paper-experiments/README.md](paper-experiments/README.md) for paper
experiment table templates. The benchmark inventory currently contains 100 real
datasets; the paper tables remain `TBD` until the reproducible batch aggregation
is completed.

## Current experiment status

The current benchmark snapshot contains 100 real datasets: 20
`connectivity_gap`, 27 `propagation_gap`, 22 `mixed_case`, and 31
`no_gap_control`. The three category `_TEMPLATE_CASE` directories are templates,
not benchmark datasets. There are also 12 promoted `case.json` entries for small-case
smoke tests; these are experiment entry points and must not be added to the
benchmark count.

The implemented workflow has two isolated phases:

```text
oracle-blind: baseline -> evidence -> diagnosis -> CCEC/CTPC -> three-way
             validation -> repaired rerun -> trace/closure gate -> freeze
post-freeze: frozen report -> hidden-oracle comparison -> optional LLM-B judge
```

The blind phase never reads the hidden oracle or expected intermediate chain.
`final_result=finding` alone is not sufficient: closure also requires the
appropriate contract consumption, accepted three-way validation, and an
accepted trace. Correctness is evaluated only after the inference report is
hashed and frozen.

## Reproduce Four Frozen Closed-Loop Results

The repository includes a portable evidence bundle for four accepted closed-
loop cases. From a clean checkout, run:

```bash
python3 LAPIS-Core/tools/verify_closed_loop_replay.py
```

This offline check verifies each packaged case input and dataset snapshot,
saved contracts and review evidence, archived scan results, accepted closure
proof, and all tracked evidence SHA-256 hashes. It ignores local Python
bytecode caches. It needs only Python's standard library; it does not need
Node.js packages, the UAST SDK, an LLM endpoint, or an API key. The bundle and
its case list are documented in
[`HOW_TO_REPLAY_ZH.md`](LAPIS-Experiments/reports/mix-closed-loop-four-replay-2026-12-27/HOW_TO_REPLAY_ZH.md).

This command replays the frozen closure evidence. To perform fresh YASA scans,
with the saved contracts and LLM reviews, prepare the local Python, Node, UAST,
and LLM environment described in that guide, then run
`LAPIS-Core/tools/replay_mix_closed_loop_with_llm.py`. Fresh LLM review may
produce a different decision; each new run is written to a separate output
directory and must pass its own closure gate.

To select a cached successful result by CVE and model, use
`LAPIS-Core/tools/replay_mix_closed_loop_record.py --case-id <case-id>
--llm-model <model>`. It verifies the portable input fingerprint and copies or
reports the archived successful run without calling the model. After a new E2E
run passes every closure check, the replay tool appends it as a new immutable
record automatically. Failed runs are never frozen. For E2E runs launched
directly with the CLI, use `LAPIS-Core/tools/freeze_mix_closed_loop_run.py`
after the report passes.

## Reproduce One Experiment Case

The repository contains the LAPIS automation code, the LAPIS-modified YASA tool
tree, benchmark inputs, and case metadata. Generated reports and API keys are
local experiment outputs and should not be treated as source inputs.
After cloning, `LAPIS-Tool` is the modified YASA tool used by the experiments.

Prerequisites:

```bash
git clone https://github.com/Ris-1kd/LAPIS.git
cd LAPIS

# Install the LAPIS-modified YASA tool dependencies.
cd LAPIS-Tool
npm install
cd ..
```

Provide the external UAST SDK path when running YASA-backed experiments. The
SDK is not committed in this repository:

```text
--uast-sdk-path /path/to/YASA-Engine-upstream/uast4py-linux-amd64
```

For LLM-backed CCEC/CTPC generation, keep the API key local and out of git.
The CLI accepts any OpenAI-compatible endpoint; DeepSeek can be selected as
follows:

```bash
cat > .lapis-llm.env <<'EOF'
LAPIS_LLM_BASE_URL=https://api.deepseek.com/v1
LAPIS_LLM_MODEL=deepseek-chat
LAPIS_LLM_API_KEY=your_api_key_here
EOF

PYTHONPATH=LAPIS-Core/src python3 -m lapis llm-smoke-test
```

To run the oracle-blind workflow over every raw benchmark manifest:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis run-benchmark-suite \
  --benchmarks-root LAPIS-Experiments/benchmarks \
  --out-dir LAPIS-Experiments/reports/full-blind-suite \
  --tool-dir LAPIS-Tool \
  --uast-sdk-path /path/to/YASA-Engine-upstream/uast4py-linux-amd64 \
  --llm-auto --base-url https://api.deepseek.com/v1 \
  --model deepseek-chat --api-key-stdin
```

After the suite is frozen, evaluate correctness separately with hidden
oracles. This stage must not feed results back into the blind run:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis evaluate-frozen-suite \
  --suite LAPIS-Experiments/reports/full-blind-suite \
  --oracle-root /path/to/hidden-oracles \
  --out-dir LAPIS-Experiments/reports/full-blind-suite-evaluation
```

Run a baseline scan for one case:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis run-yasa-case \
  --tool-dir LAPIS-Tool \
  --case LAPIS-Experiments/cases/connectivity_gap/cve-2023-24816-ipython/case.json \
  --out-dir LAPIS-Experiments/reports/reproduce-ipython/baseline \
  --uast-sdk-path /path/to/YASA-Engine-upstream/uast4py-linux-amd64 \
  --label baseline \
  --timeout-seconds 180
```

Run the same case with the latest generated CCEC contract consumed by the
modified YASA tool:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis run-yasa-case \
  --tool-dir LAPIS-Tool \
  --case LAPIS-Experiments/cases/connectivity_gap/cve-2023-24816-ipython/case.json \
  --out-dir LAPIS-Experiments/reports/reproduce-ipython/final-ccec \
  --uast-sdk-path /path/to/YASA-Engine-upstream/uast4py-linux-amd64 \
  --label final-ccec \
  --timeout-seconds 180 \
  --ccec-file LAPIS-Experiments/reports/ipython-ccec/ccec/candidate_edges.llm.json
```

Run a CTPC case:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis run-yasa-case \
  --tool-dir LAPIS-Tool \
  --case LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/case.json \
  --out-dir LAPIS-Experiments/reports/reproduce-pymysql/final-ctpc \
  --uast-sdk-path /path/to/YASA-Engine-upstream/uast4py-linux-amd64 \
  --label final-ctpc \
  --timeout-seconds 180 \
  --ctpc-file LAPIS-Experiments/reports/pymysql-llm-auto-ctpc-latest/ctpc/ctpc/ctpc.json
```

Run a mixed CCEC + CTPC case:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis run-yasa-case \
  --tool-dir LAPIS-Tool \
  --case LAPIS-Experiments/cases/mixed_case/cve-2026-24486-python-multipart/case.json \
  --out-dir LAPIS-Experiments/reports/reproduce-python-multipart/final-ccec-ctpc \
  --uast-sdk-path /path/to/YASA-Engine-upstream/uast4py-linux-amd64 \
  --label final-ccec-ctpc \
  --timeout-seconds 180 \
  --ccec-file LAPIS-Experiments/reports/python-multipart-llm-auto-mixed-latest/ccec/candidate_edges.llm.json \
  --ctpc-file LAPIS-Experiments/reports/python-multipart-llm-auto-mixed-latest/ctpc/ctpc/ctpc.json
```

Each run writes a JSON report, a Markdown report, YASA scan artifacts, and the
terminal summary. When a repaired run succeeds, the terminal output includes
`status=reported`, `findings=1`, contract consumption status, and an ordered
source-to-sink chain for manual review.

To regenerate contracts instead of reusing the checked-in latest outputs, use
the end-to-end LLM workflow:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis run-end-to-end-case \
  --tool-dir LAPIS-Tool \
  --case LAPIS-Experiments/cases/mixed_case/cve-2026-24486-python-multipart/case.json \
  --out-dir LAPIS-Experiments/reports/reproduce-python-multipart/e2e \
  --uast-sdk-path /path/to/YASA-Engine-upstream/uast4py-linux-amd64 \
  --llm-auto
```
