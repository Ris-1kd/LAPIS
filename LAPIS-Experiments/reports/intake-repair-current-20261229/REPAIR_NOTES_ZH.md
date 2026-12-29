# 三例修复说明

## CVE-2026-33310 / Intake

为静态传播分析补全跨 receiver 的映射与默认值路径表达，并让 CCEC 后的 CTPC 诊断和 trace gate 使用同一条静态 source-to-sink 路径。保存证据回放三次均通过：CCEC materialized/verified=6/6，CTPC forced=4。

## CVE-2026-33509 / Pyload

工具补上共享 Core.config 的 receiver/store 证明、配置 setter 到 getter 的静态访问路径，以及对应 CTPC transfer 审查。首轮冻结复测曾因 trace gate 不接受 CCEC 调用点之外的控制流桥而失败。现在只有在精确 CCEC 目标方法唯一解析、且该方法拥有同一静态路径上的配置 sink 时才接受桥接。修复后保存证据回放三次均通过：CCEC materialized/verified=4/1，CTPC forced=4。

## CVE-2026-40162 / Bugsink

benchmark 快照补齐与 Bugsink 2.1.0 匹配的 Snappea worker/consumer 源码，并增加通用的 registry queue dispatch 静态证据识别。工具要求 task registration、同一 registry 查找、参数恢复及 worker 调用目标均有源码证据，不把 decorator 或 enqueue 语法单独当作消费证明。保存证据回放三次均通过：CCEC materialized/verified=2/1，CTPC forced=8。

## 统一验收说明

Python 3.8.10；三例都使用冻结合同、review 和阶段 evidence 重新运行 YASA 与最终 trace gate；没有调用模型 API，也没有修改 YASA。本次三例的 trace gate 都基于静态路径与已审查并消费的 CCEC/CTPC 证据，strict_actual_trace_accepted=false，没有 runtime identity probe。三轮完整报告及原始合同/evidence 均在同目录下的 stability-replay-2026-12-29/ 与 saved-evidence-replay-2026-12-29/。
