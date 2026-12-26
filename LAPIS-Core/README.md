# LAPIS-Core

LAPIS-Core contains the reusable implementation of the access-path propagation
gap workflow.

## 离线实验评估

实验脚本可以直接调用 Python API。四个函数接受文件路径并返回字典。

```python
from lapis.assessment import analyze_failures, compare_strategies, evaluate_reviews, evaluate_rules

report = analyze_failures("LAPIS-Experiments/reports/con-full-19-pr10-rerun-20261216/summary.json")
print(report["accepted"], report["total"])
```

从仓库根目录运行以下命令。命令仅读取已有文件，无需 API 密钥。输出 JSON 记录命令行输入文件的 SHA-256。哈希只记录本次读取的版本，不能证明先前已经冻结。

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis offline-rules --reference endpoints.csv --predictions proposed.csv --prompt input.txt --forbidden withheld.txt --out results/rules.json
PYTHONPATH=LAPIS-Core/src python3 -m lapis offline-reviews --reference truth.csv --predictions reviewer.csv --out results/reviews.json
PYTHONPATH=LAPIS-Core/src python3 -m lapis offline-failures --suite LAPIS-Experiments/reports/con-full-19-pr10-rerun-20261216/summary.json --out results/errors.json
PYTHONPATH=LAPIS-Core/src python3 -m lapis offline-ablation --reference truth.csv --predictions original.csv --second reviewer.csv --out results/paired.json
```

标注与判定文件使用同一 CSV 格式。下表为模拟数据，规则命令只用前三种任务，评审命令只用后两种任务。配对比较支持全部任务。

```csv
task,item_id,label
source,item01,positive
sink,item02,negative
entrypoint,item03,unknown
example,item04,positive
chain,item05,mismatch
```

- 使用 task 和 item_id 对齐。参考表覆盖全部待评项，包括负例。每个位置应有固定且唯一的编号。chain 使用 match、mismatch，其余使用 positive、negative。所有任务允许 unknown。重复项和参考表外的判定会报错。
- 人工真值 unknown 不参与评分。缺失或弃权降低覆盖率。准确率、误接受率和误拒绝率分别以已判定样本、已判定真负类、已判定真正类为分母。召回率分母包含全部已知正例。无分母时返回 null。
- 规则评估对输入文本做字面检查。可选的 withheld.txt 每行一条需保留到事后评估的文本。只报告匹配计数，命中需人工复核，未命中不能排除语义泄漏。
- 失败归因支持批次 benchmark_suite_report.json 和复测 summary.json，按原目录读取单例报告。signals 只汇总明确未通过案例的可重叠信号，cases 保留通过案例的中间状态。端点不一致不代表人工标注一定错误。
- 消融输出同名 Markdown 表格和 SVG 图。A 为 predictions，B 为 second。只比较双方明确判定且真值已知的样本。gained 和 lost 分别统计由错转对、由对转错。结合 excluded 和各组 coverage 判断选择偏差。

## 自动端点规则实验

生成并冻结项目级入口、Source 和 Sink 规则：

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis generate-endpoint-rules \
  --dataset /path/to/python/project \
  --out-dir results/endpoint-rules \
  --generator-model deepseek-chat \
  --reviewer-model deepseek-chat
```

正式 benchmark 可使用自动端点规则替换 manifest 规则，并在入口、Source 或 Sink 命中为零时进行一次反馈修订：

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis run-benchmark-suite \
  --benchmarks-root LAPIS-Experiments/benchmarks \
  --category propagation_gap \
  --out-dir LAPIS-Experiments/reports/auto-endpoints \
  --tool-dir LAPIS-Tool \
  --uast-sdk-path external-tools/YASA-Engine-upstream/uast4py-linux-amd64 \
  --llm-auto --auto-endpoint-rules \
  --endpoint-baseline-retries 1
```

自动生成阶段不读取 manifest 端点或目标 CVE oracle。生成规则可能对应项目中另一条语义合理的漏洞路径，因此必须冻结后再运行 `evaluate-frozen-suite`。最终 finding 不能代替端点链匹配评价。

`run-benchmark-suite --auto-endpoint-rules` 默认使用 `--auto-endpoint-mode fallback`。它先运行 benchmark 的 `final-sink-only.json`；只有入口、Source 或 Sink 的实际匹配计数为零时才启动自动端点规则。自动规则冻结为 unresolved 时，case 保留人工规则和 baseline 证据，不会因规则生成未确认而直接记为执行错误。`--auto-endpoint-mode replace` 用于独立自动规则研究。

候选索引覆盖直接危险调用和三层以内项目包装函数。若项目函数将自身参数直接或经项目包装转发给 `os.system`、`subprocess.run`、`open`、`httpx.get`、`pickle.loads` 等候选 Sink，调用该项目函数的位置也会成为 Sink 候选。参数类型标注可用于消歧同名 receiver 方法，例如 `runner: CommandRunner` 对应 `CommandRunner.execute`。跨模块动态分派和无类型依赖注入仍需要后续调用图与 CCEC 分析。

当 baseline 的入口、Source 或 Sink 命中为零时，自动规则修订会读取当前 YASA 调用图中有限数量的 symbolic callsite。`Depends(get_runner)`、`Provide(get_runner)` 和 `Inject(get_runner)` 形式的参数会使用同模块依赖工厂的返回类型，辅助选择 receiver 方法摘要。

候选索引会归一化本地 import alias，例如 `import subprocess as sp` 的 `sp.run(command)` 会按 `subprocess.run(command)` 识别，`from os import system as shell` 的 `shell(command)` 会按 `os.system(command)` 识别。

候选索引还会追踪跨模块依赖工厂的返回类型、类继承、模块级单例和 `self.field` 别名。例如 `runner=Depends(get_runner)` 可通过 `get_runner() -> CommandRunner` 恢复类型，`worker = self.runner` 可恢复到 `CommandRunner`。这些证据用于消歧同名方法 Sink，避免把已可解析的动态调用误交给 CCEC。

索引会排除 benchmark 中的 `poc/`、`test/` 和 `tests/` 目录，避免目标答案或测试标注进入规则生成上下文。大型项目使用每文件源码行缓存和预计算函数范围，避免按每个调用重复扫描整个 AST。

LLM-A 只接收评分最高的 Source–Sink pair 及其关联入口、Source 和 Sink 候选。完整候选索引写入 `candidates.json`，用于冻结、评价和失败复核。

规则审查返回 `unknown` 或 `contradicted` 时，该 pair 会从下一轮 LLM-A 候选池排除。已被 LLM-B 判为 `supported` 的规则项保持锁定。

自动回退前会运行静态端点探针。探针将规则状态区分为 `rule_anchor_invalid` 与 `runtime_unreached_or_unmatched`：前者表示规则无法定位到 AST 节点，应重新识别端点；后者表示 AST 锚点存在但 YASA 尚未实际到达或匹配，应检查入口、符号解释、调用 corridor 和稳定性。

批测会将该判断写入 case 的 `endpoint_baseline_action`：`regenerate_endpoint_rules` 仅用于静态锚点错误，`diagnose_yasa_runtime` 用于静态锚点有效但 runtime 未匹配，`continue` 表示三类端点均已命中。

批测可为每个案例提供 CVE 辅助规则上下文：

```bash
--endpoint-cve-context-root inputs/cve-contexts
```

目录中的 `<case_id>.json` 会仅供 LLM-B 选择和审查单一 CVE pair。case 会记录 `endpoint_runtime_diagnosis` 和 `endpoint_runtime_action`，分别用于区分入口注册、Source 标记、Sink runtime、稳定性和 corridor 问题。

需要针对已知 CVE 配置规则时，可向规则生成命令提供独立 JSON 上下文：

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis generate-endpoint-rules \
  --dataset /path/to/project \
  --cve-context inputs/cve-context.json \
  --out-dir results/cve-assisted-rules
```

该模式只将 CVE 上下文传给 LLM-B 审查。冻结文件会记录 `rule_generation_mode: cve_assisted` 和上下文哈希，结果用于已知 CVE 链路恢复，不能作为独立规则识别指标。

在 CVE 辅助模式中，LLM-B 先从 top-k pair 中选择一个与 CVE 上下文匹配的 `pair_id`。LLM-A 只能为这一对生成规则，LLM-B 再审查文件、Source、Sink、危险位置和作用域。候选对本身不会全部写入 YASA 规则。

重复 baseline 可用于区分规则未命中、数据集变更和符号解释不稳定：

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis diagnose-baseline-stability \
  --summaries run-1/scan_summary.json run-2/scan_summary.json \
  --out results/baseline-stability.json
```

输出比较文件数、行数、入口点、Source、Sink 和 finding 计数。文件和行数一致、端点计数不同的结果标记为 `endpoint_matching_or_symbol_interpretation_instability`。

批测中可直接启用重复 baseline：

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis run-benchmark-suite \
  --benchmarks-root LAPIS-Experiments/benchmarks \
  --out-dir LAPIS-Experiments/reports/batch \
  --tool-dir LAPIS-Tool \
  --uast-sdk-path external-tools/YASA-Engine-upstream/uast4py-linux-amd64 \
  --endpoint-baseline-replicas 2
```

每个 case 的 preparation 目录会写入 `baseline_stability.json`，suite 行会写入 `baseline_stability`。默认值为 1，不增加额外 baseline。

完整批测结束后可审计四类功能链：

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis audit-benchmark-suite \
  --suite LAPIS-Experiments/reports/batch/benchmark_suite_report.json \
  --out LAPIS-Experiments/reports/batch/suite_audit.json
```

审计会分别统计端点规则冻结、baseline 端点命中、四类路由、LLM-B 审查、CCEC/CTPC 合同消费、同路径 trace 和闭环。它不读取 CVE oracle。冻结后可额外运行 `evaluate-frozen-suite` 检查端点和完整路径是否符合人工 oracle。

审计中的 baseline 端点计数来自 preparation baseline；CCEC/CTPC 消费来自最终重分析报告，避免将合同尚未应用前的 baseline 误作为合同消费结果。

端点识别的开发集和测试集应使用独立标注 CSV。每个 CSV 使用 `task,item_id,label`，task 为 `entrypoint`、`source` 或 `sink`，label 为 `positive`、`negative` 或 `unknown`：

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis evaluate-endpoint-splits \
  --development-reference labels/development-reference.csv \
  --development-predictions results/development-predictions.csv \
  --test-reference labels/test-reference.csv \
  --test-predictions results/test-predictions.csv \
  --out results/endpoint-split-evaluation.json
```

该命令分开报告开发集和测试集的 endpoint、source、sink precision、recall、覆盖率、误接受和误拒绝。测试集标注不得反馈给同一批规则生成或修订。

冻结规则可直接导出为候选级 predictions CSV：

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis export-endpoint-predictions \
  --freeze results/endpoint-rules/frozen_rules.json \
  --candidates results/endpoint-rules/candidates.json \
  --out results/endpoint-predictions.csv
```

Planned modules:

```text
src/lapis/
  locator/      forward frontier, backward dependency, convergence location
  evidence/     local structure extraction and Evidence Pack construction
  candidates/   access-path edge generation and ranking
  ctpc/         CTPC schema and lowering logic
  validate/     YASA runner and validation result checking
```

The core package should avoid hard-coding a specific CVE. Case-specific rules,
baseline artifacts, and reports belong in `../LAPIS-Experiments`.

## Auditable blind experiments

Gap routing is evidence-driven: `gap_type` and `repair_branch` are retained as
dataset/evaluation metadata but are not consumed by Evidence Gate, Gap
Diagnosis, or the oracle-safe CCEC prompt. Before a frozen synthesis run, build
and verify a label-free input bundle:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis build-blind-bundle \
  --case path/to/case.json \
  --evidence path/to/evidence_pack.json \
  --baseline-summary path/to/scan_summary.json \
  --callgraph path/to/callgraph.json \
  --out-dir path/to/blind-bundle

PYTHONPATH=LAPIS-Core/src python3 -m lapis verify-blind-bundle \
  --bundle-dir path/to/blind-bundle
```

The bundle removes declared repair labels, CVE/project identity metadata, and
oracle/expected-result fields. `manifest.json` records removed fields and a
SHA-256 digest for every synthesis input. Verification rejects modified files
and recursively rejects forbidden fields. Hidden oracles must remain outside
the bundle and are read only by the independent final evaluation stage.

## Four-Class CVE Workflow

The front door routes cases as follows:

```text
connectivity_gap -> CCEC -> re-analysis
propagation_gap  -> CTPC -> re-analysis
mixed_case       -> CCEC -> LLM-B review -> re-diagnosis -> optional CTPC -> LLM-B review -> re-analysis
no_gap_control   -> stop after the baseline finding; do not force a repair
```

For a declared `mixed_case`, the benchmark runner may try CCEC when blind
diagnosis would otherwise defer. This only admits candidate generation: each
edge must pass the concrete structural checks and LLM-B independent review
before YASA applies it. After the CCEC rerun, CTPC is considered only when the
updated run reports `materializedMatched > 0`, the updated evidence establishes
a complete source-to-sink call path, and a propagation gap remains.
Closed-loop acceptance checks that YASA consumed the repair, LLM-B accepted the
relevant contracts, and the final SARIF trace matches the expected endpoints.
The E2E acceptance path does not use the
must-link/must-not-link/must-kill three-way sample validation.

The current batch commands operate on promoted cases under
`LAPIS-Experiments/cases`. They do not automatically run all 100 raw benchmark
directories. Representative cases have exercised all four branches; blind
promotion from a new raw benchmark has currently been exercised for the
urllib3 connectivity case.

### Manifest-driven single-benchmark runner

`run-benchmark-end-to-end` promotes one raw `manifest.json`, reads the checker
ID from its rule file, runs a preparation baseline, builds oracle-blind evidence
when repair is needed, and executes the normal routed E2E workflow:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis run-benchmark-end-to-end \
  --benchmark LAPIS-Experiments/benchmarks/<gap_type>/<case_id> \
  --case-dir LAPIS-Experiments/cases/<gap_type>/<case_id> \
  --out-dir LAPIS-Experiments/reports/manifest-runs/<case_id> \
  --tool-dir LAPIS-Tool \
  --uast-sdk-path external-tools/YASA-Engine-upstream/uast4py-linux-amd64 \
  --llm-auto --model gpt-5
```

For `mixed_case`, the manifest category enables the deferred CCEC probe
described above; it does not supply edges or CTPC propagation facts. Evidence
Gate and Gap Diagnosis
route from observed baseline facts.

List the current CVE case dataset:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis list-cases \
  --cases-root /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases \
  --out /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/reports/case_index.json
```

Run the front-door repair workflow for all cases:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis run-repair-workflow \
  --cases-root /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases \
  --out /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/reports/repair_workflow_report.json
```

This command writes, per case:

```text
evidence/evidence_gate.json
evidence/gap_diagnosis.json
ccec/candidate_edges.json       for connectivity_gap and suspected post-CCEC cases
ccec/validation_report.json     structural CCEC validation
```

Run the full end-to-end loop for one case:

For a newly promoted raw benchmark, run its baseline first and create
`cases/<gap_type>/<case_id>/evidence/evidence_pack.json` with `build-evidence`.
The E2E runner consumes this evidence pack but does not create it implicitly.
This is required in particular for connectivity cases where the baseline does
not reach the configured final sink; without verified source/sink anchors the
Evidence Gate intentionally stops rather than exposing benchmark oracle data.

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis run-end-to-end-case \
  --tool-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Tool \
  --case /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/mixed_case/cve-2026-24486-python-multipart/case.json \
  --out-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/mixed_case/cve-2026-24486-python-multipart/e2e \
  --uast-sdk-path /home/ubuntu/llm-yasa-repair/YASA-Engine-upstream/uast4py-linux-amd64
```

This command writes:

```text
e2e/runs/baseline/
e2e/runs/post-ccec/
e2e/runs/post-ccec-ctpc/     only when CTPC is confirmed and ctpc/ctpc*.json exists
e2e/evidence/initial_evidence_gate.json
e2e/evidence/initial_gap_diagnosis.json
e2e/evidence/post_ccec_evidence_gate.json
e2e/evidence/post_ccec_gap_diagnosis.json
e2e/ccec/candidate_edges.json
e2e/end_to_end_report.json
e2e/end_to_end_report.md
```

Run the same loop for every case:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis run-end-to-end-cases \
  --tool-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Tool \
  --cases-root /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases \
  --out-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/reports/e2e \
  --uast-sdk-path /home/ubuntu/llm-yasa-repair/YASA-Engine-upstream/uast4py-linux-amd64
```

Inference commands do not accept `--oracle` or `--oracle-root`, do not search
case directories for hidden answers, and do not consume pre-authored case-local
CTPC files. They write `lapis.blind_inference.v1` plus a SHA-256 sidecar. Only
after that report is frozen may a separate evaluator open the oracle:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis evaluate-frozen-result \
  --inference path/to/end_to_end_report.json \
  --oracle path/to/hidden_oracle.json \
  --out path/to/evaluation.json
```

The evaluator records hashes of both files and compares predicted gap type,
selected repair order, and final result. It also requires the inference-stage
`.sha256` sidecar to match, the blind-inference schema to be present, and
`oracle_accessed` to be false. A reported finding is not considered accepted
unless all freeze, isolation, and oracle-comparison checks pass.

Optional LLM automation is configured for the Asia OpenAI-compatible
chat-completions endpoint documented at https://llm-api.apifox.cn/llm-api-quickstart.
Configure the authorized endpoint, model, and API key once. The command reads
the key from a hidden prompt, writes `.lapis-llm.env` with mode `0600`, and
never places the key in command-line arguments:

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis configure-llm \
  --base-url https://llm-api.net/v1 \
  --model gpt-5 \
  --force

PYTHONPATH=LAPIS-Core/src python3 -m lapis llm-config-check
PYTHONPATH=LAPIS-Core/src python3 -m lapis llm-smoke-test
```

`.lapis-llm.env` is ignored by Git. The automation sends the credential only
to the configured host. It does not implicitly retry a different regional or
global domain; changing hosts requires an explicit configuration or
`--base-url` selection.

Environment variables remain available for ephemeral CI configuration:

```bash
export LAPIS_LLM_BASE_URL=https://llm-api.net/v1
export LAPIS_LLM_MODEL=gpt-5
export LAPIS_LLM_API_KEY=...
```

For one-off tests without exporting a key:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis llm-smoke-test \
  --base-url https://llm-api.net/v1 \
  --model gpt-5 \
  --api-key-stdin
```

With `--llm-auto`, the E2E runner calls the configured LLM when CCEC/CTPC
synthesis is needed:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis run-end-to-end-case \
  --tool-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Tool \
  --case /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/mixed_case/cve-2026-24486-python-multipart/case.json \
  --out-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/mixed_case/cve-2026-24486-python-multipart/e2e \
  --uast-sdk-path /home/ubuntu/llm-yasa-repair/YASA-Engine-upstream/uast4py-linux-amd64 \
  --llm-auto
```

To validate LLM-backed automation across the whole dataset, use the feasibility
suite. It first smoke-tests the configured LLM API, then runs the full E2E case
suite with LLM synthesis enabled. It uses the locally configured key and does
not write the key to the report. Only the explicitly configured endpoint is
contacted:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis run-llm-feasibility-suite \
  --tool-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Tool \
  --cases-root /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases \
  --out-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/reports/llm-feasibility \
  --uast-sdk-path /home/ubuntu/llm-yasa-repair/YASA-Engine-upstream/uast4py-linux-amd64 \
  --model gpt-5 \
  --llm-connectivity-timeout-seconds 3
```

The command writes `llm_feasibility_report.json`,
`llm_feasibility_report.md`, and, when the smoke test passes,
`e2e/end_to_end_suite_report.json`.

Expected routing:

```text
connectivity_gap:
  CVE-2023-24816 / IPython -> CCEC
  CVE-2024-27758 / RPyC    -> CCEC

propagation_gap:
  CVE-2024-36039 / PyMySQL -> CTPC

mixed_case benchmark group:
  CVE-2025-55156 / pyLoad           -> CCEC first, then CTPC if still broken
  CVE-2026-24486 / python-multipart -> CCEC first, then CTPC if still broken

control:
  CVE-2023-4033 / MLflow -> stop, already reported
```

Generate and structurally validate CCEC candidates for one case:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis generate-ccec-candidates \
  --case /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/mixed_case/cve-2024-27758-rpyc/case.json \
  --out /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/mixed_case/cve-2024-27758-rpyc/ccec/candidate_edges.json

PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis validate-ccec-candidates \
  --candidates /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/mixed_case/cve-2024-27758-rpyc/ccec/candidate_edges.json \
  --out /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/mixed_case/cve-2024-27758-rpyc/ccec/validation_report.json
```

## Prototype Command

From the workspace root:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis build-evidence \
  --case /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/case.json \
  --out /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/evidence/evidence_pack.json
```

Build a CTPC prompt:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis build-ctpc-prompt \
  --evidence /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/evidence/evidence_pack.json \
  --out /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/llm/ctpc_prompt.md
```

Run the overall repair workflow front door:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis evidence-gate \
  --case /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/case.json \
  --evidence /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/evidence/evidence_pack.json \
  --out /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/gate/evidence_gate_report.json

PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis diagnose-gap \
  --gate /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/gate/evidence_gate_report.json \
  --out /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/diagnosis/gap_diagnosis.json
```

`evidence-gate` implements Step 1 of the repair workflow. It classifies a
no-finding case as `candidate_fn`, `true_negative`, `safe_killed`,
`infeasible`, `deferred`, or `already_reported`. `diagnose-gap` implements
Step 2 and routes a `candidate_fn` to `connectivity_gap` or
`propagation_gap`. When both connectivity and propagation evidence appear in
baseline, it still reports `connectivity_gap` with
`secondary_gap=possible_propagation_gap` and
`needs_post_ccec_rediagnosis=true`; the mixed case is confirmed only after
CCEC repair, rerun, and rediagnosis.

Materialize a CTPC response:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis materialize-ctpc \
  --response /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/llm/ctpc_response.seed.json \
  --out-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql
```

Build a validation-sample prompt:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis build-validation-prompt \
  --evidence /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/evidence/evidence_pack.json \
  --ctpc /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/ctpc/ctpc.json \
  --out /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/llm/validation_prompt.md
```

Upgrade a legacy CTPC into the structured CTPC v2 schema:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis upgrade-ctpc-v2 \
  --ctpc /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/ctpc/ctpc.json \
  --out /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/ctpc/ctpc.v2.json
```

`ctpc.v2` replaces free-form edge conditions with structured fields:

```text
applies_to.risk_kind
fact_types[].shape
propagation_edges[].event
propagation_edges[].pattern.kind
propagation_edges[].from / propagation_edges[].to
function_summaries[].pattern.kind
function_summaries[].from / function_summaries[].to
kill_conditions[].pattern / kill_conditions[].effect
```

`function_summaries` are the structured hook for cross-function access-path
semantics. The first supported summary kind is `return_fact_from_argument`,
which maps an actual argument fact, for example `$arg0.keys()[*]`, to a call
return fact that later propagation edges can consume.

Materialize validation samples:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis materialize-validation \
  --response /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/llm/validation_response.seed.json \
  --out-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql
```

Build YASA rules for the three validation samples:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis build-validation-rules \
  --validation-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation \
  --out-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/yasa-rules
```

Run the current CTPC validation loop:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis validate-ctpc \
  --ctpc /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/ctpc/ctpc.json \
  --validation-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation \
  --out-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/reports
```

This validation loop is local CTPC semantic validation. It checks whether the
candidate contract explains the access-path breakpoint on generated
must-flow/must-not-flow/must-kill samples. It is not the final proof that the
original CVE source-to-final-sink chain is reported.

Run upstream YASA on the same validation set:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis run-yasa-validation \
  --tool-dir /home/ubuntu/llm-yasa-repair/YASA-Engine-upstream \
  --validation-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation \
  --rules-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/yasa-rules \
  --out-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/yasa-runs \
  --uast-sdk-path /home/ubuntu/llm-yasa-repair/YASA-Engine-upstream/uast4py-linux-amd64 \
  --label upstream-baseline
```

Run YASA on the original full CVE case:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis run-yasa-case \
  --tool-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Tool \
  --case /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/case.json \
  --out-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/full-cve-runs \
  --uast-sdk-path /home/ubuntu/llm-yasa-repair/YASA-Engine-upstream/uast4py-linux-amd64 \
  --label lapis-tool-ctpc-v2 \
  --ctpc-file /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/ctpc/ctpc.v2.json
```

This is the final acceptance direction for a case: the enhanced analyzer should
report the complete original CVE chain through the real dataset entrypoint and
final sink rule.

Build the feasibility closure report:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis build-feasibility-report \
  --ctpc-validation /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/reports/validation_report.json \
  --baseline-yasa /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/yasa-runs/upstream-baseline_yasa_validation_report.json \
  --out /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/reports/feasibility_closure.json
```

Run LAPIS-Tool with a CTPC file:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis run-yasa-validation \
  --tool-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Tool \
  --validation-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation \
  --rules-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/yasa-rules \
  --out-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/yasa-runs \
  --uast-sdk-path /home/ubuntu/llm-yasa-repair/YASA-Engine-upstream/uast4py-linux-amd64 \
  --label lapis-tool-ctpc \
  --ctpc-file /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/ctpc/ctpc.json
```

Run LAPIS-Tool with the structured CTPC v2 file:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis run-yasa-validation \
  --tool-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Tool \
  --validation-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation \
  --rules-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/yasa-rules \
  --out-dir /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/yasa-runs \
  --uast-sdk-path /home/ubuntu/llm-yasa-repair/YASA-Engine-upstream/uast4py-linux-amd64 \
  --label lapis-tool-ctpc-v2 \
  --ctpc-file /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/ctpc/ctpc.v2.json
```

Build a closed feasibility report:

```bash
PYTHONPATH=/home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Core/src \
python3 -m lapis build-feasibility-report \
  --ctpc-validation /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/reports/validation_report.json \
  --baseline-yasa /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/yasa-runs/upstream-baseline_yasa_validation_report.json \
  --enhanced-yasa /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/validation/yasa-runs/lapis-tool-ctpc_yasa_validation_report.json \
  --out /home/ubuntu/llm-yasa-repair/LAPIS/LAPIS-Experiments/cases/propagation_gap/cve-2024-36039-pymysql/reports/feasibility_closure.json
```
