# 四例 mix 闭环复测说明

## 拉取后先验证保存的四个结果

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

这一步核对四例的已保存通过判定、闭环证据和 SHA-256。它验证的是仓库中保存的那次结果，没有重新运行 YASA，也没有重新生成 CCEC/CTPC。

四例是：

- `cve-2025-55156-pyload`
- `cve-2026-24486-python-multipart`
- `cve-2025-54412-skops`
- `cve-2024-9774-python-sql`

## 从输入重新运行完整流程

当前证据包**不能单独完成四例从输入开始的完整 E2E 重跑**。它保存了闭环证书和一部分关键证据，但没有在同一目录中封装四例完整的 inference case、全部数据集/规则快照、每例的 CCEC/CTPC 合约与 review 输入，以及可复用的依赖环境。历史报告中也有本机绝对路径。

完整重跑还需要本机安装并可执行的 LAPIS Tool 和 UAST SDK、每个案例所需的 Python 依赖，以及可用的模型服务配置。模型 API key 不应放进 Git；其他人需要在本机单独配置。即使环境相同，LLM 重新生成的内容也可能不同，因此完整重跑的通过率需要重新实测，不能从本地证书校验推断。

因此，当前可直接重复的是上面的**保存结果校验**。若目标是让其他人从头重跑并得到同样的四例流程，还需要另行制作带固定输入、规则、合约、依赖锁定和逐例运行命令的可执行复测包；本文件不把冻结证据校验称为完整 E2E 复现。
