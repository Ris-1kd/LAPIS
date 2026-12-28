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

这一步核对四例的可移植 case 输入、数据集和规则快照、归档的完整 E2E 报告、闭环门禁、最终 finding，以及包内所有受 Git 跟踪证据文件的 SHA-256。本机生成的 Python 字节码缓存不属于归档证据，会被忽略。它会离线重放闭环判定，不调用 LLM，也不重新运行 YASA。

四例完整运行材料保存在 `archives/`，便携输入、数据集、规则和 runtime probe fixture 在 `cases/`：

- `cve-2025-55156-pyload`
- `cve-2026-24486-python-multipart`
- `cve-2025-54412-skops`
- `cve-2024-9774-python-sql`

## 从输入重新执行分析流程

当前包可以完整复测四例归档的闭环证据；离线复测不会重新启动 YASA。包内 case 输入、数据集、规则和 runtime probe fixture 使用相对路径，原始报告保留作证据档案。校验器会逐例确认 full gate/closure、独立 review 状态、最终 YASA finding 和所有证据文件哈希。

若要从头重跑分析，还需要本机可执行的 LAPIS Tool 和 UAST SDK、案例依赖，以及模型服务配置。API key 不放进 Git，需在本机配置。若重新生成合约，LLM 输出可能变化；这种 fresh run 必须单独记录新结果，不能覆盖本包的冻结证据。

因此，其他人拉取后可以用同一命令稳定复测四例归档闭环。它验证完整报告、规则/合约证据和最终 finding；它不声称重新调用分析器产生相同输出。
