# 四例 mix 闭环复测说明

## 拉取后复测保存的四个完整闭环证据

在仓库根目录执行：

```bash
git pull origin main
python3 LAPIS-Core/tools/verify_closed_loop_replay.py
```

成功时会看到：

```text
Verified 4 frozen closed-loop results; evidence hashes and closure proofs match.
No LLM or external analysis service was called.
```

这一步核对四例的可移植 case 输入、数据集和规则快照、保存的 CCEC/CTPC 合同与 review、归档扫描结果、闭环证明、最终 finding，以及包内所有受 Git 跟踪证据文件的 SHA-256。本机生成的 Python 字节码缓存不属于归档证据，会被忽略。它离线检查已冻结的闭环证据，不调用 LLM，也不重新运行 YASA。

四例阶段材料保存在 `archives/`，便携输入、数据集、规则和 runtime probe fixture 在 `cases/`：

- `cve-2025-55156-pyload`
- `cve-2026-24486-python-multipart`
- `cve-2025-54412-skops`
- `cve-2024-9774-python-sql`

Python-SQL 的通过依据是 `archives/mix-pr12-27/cve-2024-9774-python-sql/closure-attempt-7.json` 及其对应最终扫描、合同、review、runtime probe 和 trace。包内较早的 `end_to_end_report.json` 记录了一次失败尝试，不作为通过证明。

按 CVE 和模型选择冻结成功版本：

```bash
python3 LAPIS-Core/tools/replay_mix_closed_loop_record.py \
  --case-id cve-2025-55156-pyload --llm-model deepseek-chat
```

该命令先核对全包和 case 输入指纹，再指向归档成功报告/证明；不调用 LLM 或 YASA。可加 `--out-dir /tmp/pyload-frozen-replay` 将归档阶段文件复制到新目录。模型或输入指纹没有匹配的成功记录时会拒绝回放，不会重新生成。

## 从输入重新执行分析流程

当前包可离线核验四例保存的闭环证据；离线检查不会重新启动 YASA。包内 case 输入、数据集、规则和 runtime probe fixture 使用相对路径，原始报告保留作证据档案。校验器逐例确认闭环证明、独立 review 状态、最终 YASA finding 和所有证据文件哈希。

## 新鲜 LLM 复测

要重新执行分析阶段并用保存的合同作为种子，在仓库根目录准备环境：

```bash
python3 -m venv .venv-mix-replay
source .venv-mix-replay/bin/activate
python -m pip install -r LAPIS-Experiments/reports/mix-closed-loop-four-replay-2026-12-27/runtime-requirements.txt
(cd LAPIS-Tool && bash install_deps.sh)
```

为 LLM 配置本机 `.lapis-llm.env`，不要提交 API key。`install_deps.sh` 下载 UAST 工具；Linux x86-64 的 Python SDK 路径为 `LAPIS-Tool/deps/uast4py/uast4py`。随后运行：

```bash
PYTHONPATH=LAPIS-Core/src python LAPIS-Core/tools/replay_mix_closed_loop_with_llm.py \
  --uast-sdk-path LAPIS-Tool/deps/uast4py/uast4py \
  --out-root /tmp/lapis-mix-llm-replay
```

脚本逐例重跑 YASA 阶段，优先使用归档中的 CCEC/CTPC 合同和 review。默认新鲜模式下，当前 evidence 与 review 种子不匹配时会调用配置的 LLM 重新审查；只有 closure gate 全部通过的运行才会自动追加保存为新版本。`--frozen-review-replay` 模式只回放保存的 review/合同，不调用 LLM，但仍会真实重跑 YASA 和 trace/closure gate。Skops runtime probe 使用当前虚拟环境的 Python，并依赖固定的 runtime requirements。失败结果写在独立目录，不覆盖成功归档。

在已有相同 CVE/provider/model 的成功记录上，从冻结合同/review 真正重跑 YASA：

```bash
PYTHONPATH=LAPIS-Core/src python LAPIS-Core/tools/replay_mix_closed_loop_with_llm.py \
  --frozen-review-replay \
  --llm-provider deepseek --llm-model deepseek-chat \
  --uast-sdk-path LAPIS-Tool/deps/uast4py/uast4py \
  --out-root /tmp/lapis-mix-frozen-yasa-replay
```

这不是复制旧报告：脚本重新扫描 baseline/post-CCEC/final YASA，并重新检查 review、finding、runtime/static path 与 trace gate。`closure_accepted=true` 才算这一轮通过；失败的 E2E 报告会留在输出目录中，但不进入成功记录。

若使用 E2E CLI 直接运行（而非上面的 replay 工具），只有 closure gate 全部通过时，才用此命令追加保存：

```bash
python3 LAPIS-Core/tools/freeze_mix_closed_loop_run.py \
  --case-id cve-2025-55156-pyload \
  --llm-provider deepseek --llm-model deepseek-chat \
  --run-dir /tmp/lapis-mix-llm-replay/cve-2025-55156-pyload
```

它会保存该次完整阶段文件、模型/provider 标识和 portable case 输入指纹，更新哈希清单；不会覆盖旧成功版本。输入快照变化后，旧记录不会被复用。

因此，其他人拉取后可以用同一命令稳定复测四例归档闭环。它验证完整报告、规则/合约证据和最终 finding；它不声称重新调用分析器产生相同输出。
