# 六例 mix 闭环复测说明

## 归档案例

本 bundle 保留原有 Pyload 记录，并加入五个 LAPIS-12.28 迁移成功记录。新增记录都按 Pyload 的目录格式保存：`archives/records/<case-id>/<run-id>/`。每个目录包含完整 E2E 报告、CCEC/CTPC 合同和 review、阶段证据、各阶段扫描结果以及 trace 验收。

- `cve-2025-55156-pyload`（仓库已有）
- `cve-2024-32982-litestar`
- `cve-2024-9774-python-sql`
- `cve-2025-54412-skops`
- `cve-2026-24486-python-multipart`
- `cve-2026-42352-pygeoapi`

## 离线核验归档

在仓库根目录执行：

```bash
python3 LAPIS-Core/tools/verify_closed_loop_replay.py
```

成功时输出：

```text
Verified 6 frozen closed-loop results; evidence hashes and closure proofs match.
No LLM or external analysis service was called.
```

这一步核对六例的便携输入、数据集和规则快照、保存的 CCEC/CTPC 合同与 review、完整归档报告、闭环证明、最终 finding，以及 bundle 内证据文件的 SHA-256。它只核验已保存材料，不重新运行 YASA，也不调用 LLM。

## 查看或复制单例归档

例如定位 Litestar 最新冻结记录：

```bash
python3 LAPIS-Core/tools/replay_mix_closed_loop_record.py \
  --case-id cve-2024-32982-litestar --llm-model deepseek-chat
```

可添加 `--out-dir /tmp/lapis-litestar-archive` 将完整阶段材料复制到新目录。该命令核验 bundle、输入指纹和归档闭环证明，然后定位或复制存档文件；它不调用 YASA 或 LLM。其他五个 case 使用相同命令，只需替换 `--case-id`。

## 从冻结合同重新运行 YASA

若要重新执行 baseline、post-CCEC 和最终 YASA，并使用保存的 review/合同作为输入，先准备 Python 依赖和 UAST SDK：

```bash
python3 -m venv .venv-mix-replay
source .venv-mix-replay/bin/activate
python -m pip install -r LAPIS-Experiments/reports/mix-closed-loop-four-replay-2026-12-27/runtime-requirements.txt
(cd LAPIS-Tool && bash install_deps.sh)
```

随后运行冻结 review 模式。默认遍历 manifest 中的六个案例；可重复传入 --case-id 只跑指定案例。Pyload 的 Python 3.8 兼容 shim 需要放在 PYTHONPATH 首位。manifest 中带已接受运行时探针种子的案例会先按 source/sink 文件哈希验证并回放该证据；其他配置会重新执行探针。

运行命令：

    PYTHONPATH=LAPIS-Experiments/reports/mix-closed-loop-four-replay-2026-12-27/cases/pyload/python38-compat:LAPIS-Core/src python LAPIS-Core/tools/replay_mix_closed_loop_with_llm.py --frozen-review-replay --no-freeze-successes --timeout-seconds 300 --llm-provider deepseek --llm-model deepseek-chat --uast-sdk-path LAPIS-Tool/deps/uast4py/uast4py --out-root /tmp/lapis-mix-frozen-yasa-replay

冻结 review 模式不调用 LLM，但会真实重跑 baseline、post-CCEC、最终 YASA 以及闭环/trace gate。只有每个新报告自身的 closure_accepted=true 且 trace gate 通过才算该次复测通过。失败结果保存在独立输出目录；加上 --no-freeze-successes 后不会向 bundle 追加重复归档。
直接 E2E 运行产生的新成功结果，可按 Pyload 相同方式追加归档：

```bash
python3 LAPIS-Core/tools/freeze_mix_closed_loop_run.py \
  --case-id cve-2024-32982-litestar \
  --llm-provider deepseek --llm-model deepseek-chat \
  --run-dir /tmp/lapis-mix-frozen-yasa-replay/cve-2024-32982-litestar
```

归档器只接受 oracle-blind 且 closure gate 全部通过的报告；它追加新 run id，不覆盖历史成功记录，并更新 `manifest.json` 和 `SHA256SUMS`。
