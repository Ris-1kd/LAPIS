# Intake、Pyload、Bugsink 保存证据回放报告

日期：2026-12-29  
工具：LAPIS-12.28  
Python：3.8.10  
回放模式：冻结 CCEC/CTPC 合同和审查结果；每次重新运行 YASA 与闭环验收；未调用模型 API，报告中 oracle_accessed 均为 false。

## 结论

修正 trace 校验后，三例使用同一份保存证据各独立回放三次，九次均 closure.accepted=true、trace_validation.accepted=true，CCEC/CTPC 计数每例三轮一致。

| 案例 | CCEC materialized / verified | CTPC forced | 三轮闭环 |
| --- | ---: | ---: | --- |
| CVE-2026-33310 / Intake | 6 / 6 | 4 | 3/3 通过 |
| CVE-2026-33509 / Pyload | 4 / 1 | 4 | 3/3 通过 |
| CVE-2026-40162 / Bugsink | 2 / 1 | 8 | 3/3 通过 |

这证明当前工具逻辑下，保存的证据可重复消费并通过本工具的静态路径闭环验收。三例所有 finding 的 strict_actual_trace_accepted 均为 false：trace gate 是通过静态 source-to-sink 数据流图以及已审查、已消费的 CCEC/CTPC 路径证据接受；本轮没有 runtime identity probe，也没有严格动态运行时身份路径验收。

## 中途失败与修改

第一次冻结回放中，Intake 和 Bugsink 通过；Pyload 有最终 finding，CCEC/CTPC 合同和审查也通过，但 trace gate 拒绝，closure 失败项只有 trace_validation_accepted。

具体是 Pyload 的 CCEC 调用边把调用补到 ThreadManager.try_reconnect，而该调用点并不属于 taint 静态值流边。旧校验只接受调用点在值流图上的桥接，未接受“已验证的精确目标方法拥有同一静态路径上的配置 sink”这种控制流桥接。于是同一份 Pyload 合同计数仍为 CCEC 4/1、CTPC 4，但报告从 finding 降成 invalid_finding。

已在 LAPIS-Core/src/lapis/trace_validation.py 增加通用校验分支：仅当 CCEC 目标唯一解析到一个方法，且配置 sink 的精确文件/行号落在该方法定义内，并且该 sink 是已证明静态 source-to-sink 路径的一部分，才把该 CCEC dispatch 当作静态路径桥接。原有 CCEC 消费可靠性、目标精确匹配、静态路径覆盖、CTPC 审查与 finding 检查仍需全部成立。修改后 Pyload 三轮回放都通过，Intake 与 Bugsink 的三轮结果也保持通过。

## 证据与回放

保存种子材料位于 saved-evidence-replay-2026-12-29/。每例均保存 case、CCEC 合同、CCEC review 及其 evidence、CTPC 合同、CTPC review 及其 evidence、原始 E2E 报告和 trace validation；manifest.json 记录材料哈希和数据集指纹。

修复后第一轮报告：
- post-fix/intake/end_to_end_report.json
- post-fix/pyload/end_to_end_report.json
- post-fix/bugsink/end_to_end_report.json

修复后第二轮报告：
- post-fix-repeat2/intake/end_to_end_report.json
- post-fix-repeat2/pyload/end_to_end_report.json
- post-fix-repeat2/bugsink/end_to_end_report.json

修复后第三轮报告：
- post-fix-repeat3/intake/end_to_end_report.json
- post-fix-repeat3/pyload/end_to_end_report.json
- post-fix-repeat3/bugsink/end_to_end_report.json

修复前冻结回放保留在 intake、pyload、bugsink 子目录中，用于记录 Pyload 的 trace gate 失败，不计入修复后 3/3 统计。

## 固定环境与复现方式

Python 3.8.10；工具路径为 /home/unszzz/q/LAPIS-12.28/LAPIS-Tool；UAST SDK 为 /home/unszzz/q/LAPIS-12.28/LAPIS-Tool/deps/uast4py/uast4py。三例的 case、dataset、合同、review 和 evidence 路径以及 SHA-256 见 manifest.json。当前 LAPIS-Core Python 源文件指纹（按相对路径、NUL、内容、NUL 顺序写入 SHA-256）为 c2c1a71e5ca39c2a67af60fbbd10f253eed9748c34f162bbe2cf9df806bcbdd5；trace_validation.py SHA-256 为 93add512a53b672cf0291e9fc8b0a154ea1c51cca6e7b494af3c87ea15c05a57。

每次回放使用以下 CLI 形式，并把 CASE、OUT、SEED 替换为对应案例目录：

PYTHONPATH=LAPIS-Core/src /home/unszzz/work/lapis-py3810-venv/bin/python3.8 -m lapis.cli run-end-to-end-case \
  --tool-dir /home/unszzz/q/LAPIS-12.28/LAPIS-Tool \
  --case SEED/case.inference.json --out-dir OUT \
  --uast-sdk-path /home/unszzz/q/LAPIS-12.28/LAPIS-Tool/deps/uast4py/uast4py \
  --timeout-seconds 300 \
  --ccec-seed-contract SEED/ccec/contract.json \
  --ccec-review-seed SEED/ccec/review.json \
  --ccec-review-seed-evidence SEED/ccec/review_evidence.json \
  --ctpc-seed-contract SEED/ctpc/contract.json \
  --ctpc-review-seed SEED/ctpc/review.json \
  --ctpc-review-seed-evidence SEED/ctpc/review_evidence.json \
  --frozen-review-replay --replay-prepared-ctpc

## 验收口径

本报告把 closure.accepted 和 trace_validation.accepted 作为闭环通过条件；strict_actual_trace_accepted 单独记录，不将静态路径验收表述为运行时身份探针验收。修复后的三轮结果均稳定，且没有覆盖原始报告或用户已有文件。
