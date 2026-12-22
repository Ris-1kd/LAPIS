# propagation_gap 静态图 gate 九例复核（2026-12-22）

范围只包含原先被静态 source-to-sink 图 gate 拦截的 9 个 benchmark。复核没有读取官方 oracle。

## 结果

9 例新鲜批测的闭环通过为 3/9：jaraco-context、Poetry、FastMCP。随后针对新发现修复重测了两个 trestle 案例：46345 的 source provenance 修正后通过；46439 的动态 `**kwargs` mapping fact transfer 修正后通过。因此当前已复核通过 5/9。Stata 的静态链路图已修正，但 YASA 仍未产出 finding。

| Benchmark | 当前结果 | 具体断点 |
|---|---|---|
| ONNX | gate 未过 | source 参数进入 `set_external_data` 后，经过 `tensor.external_data` 动态 key/value 写入，再由 `ExternalDataInfo` 读回 `info.location`；静态图尚未表达对象字段存储和读取。 |
| jaraco-context | 闭环通过 | `tarfile.open(fileobj=req) as tf` 的上下文管理器返回对象绑定缺边，已补。 |
| Mesop | gate 未过 | request code 经 decode 写入临时 `.py` 文件，再按相同路径执行；当前图/运行时缺少“文件写入内容到后续模块执行”的持久化 transfer。 |
| Poetry | 闭环通过 | `ZipFile(source)` / `tarfile.open(source) as archive` 的上下文管理器返回对象绑定缺边，已补。 |
| trestle 46345 | 定向重测通过 | source metadata 锚在 `_run` 定义行，而变量实际绑定在 `output_path = pathlib.Path(args.output)`；source anchor 现按静态绑定定位到 115 行，trace 通过。 |
| trestle 46439 | 定向重测通过 | `template.render(**lut)` 同时有 receiver 和 kwargs；旧 gate 跳过 kwargs，运行时也只按 receiver 查 taint。现补全 kwargs sink transfer，`*` key 使用有证据的 tainted mapping fact。 |
| Stata MCP | 尚未通过 | 之前 `*args` 被错误当成单个位置参数，造成 `log_name → dofile_path` 假路径；现拆成 `args[1] → log_name`，图链正确。但 sink 的 `input=commands` keyword fact 在运行时未能消费，YASA 仍为 0 finding。 |
| FastMCP Telegram | 闭环通过 | `if not session_path.is_file():` 锚点不完整及 receiver sink 遗漏已修。 |
| Ray | gate 未过 | source bytes 经 tar iterator/generator、`yield` 元组、sample mapping 和 decoder 循环到 `pickle.loads(value)`；静态图尚未表达迭代元素/生成器产出和容器取值传递。 |

## 代码变更

- AST sink 解析现在从具体 scoped call 证据恢复截断的 call anchor，并同时处理 receiver、位置参数和关键字参数。
- `with factory(...) as receiver` 绑定写入静态图；对象接收者路径可被 gate 验证。
- class-qualified method call 不再错误地扣除隐式 receiver 参数位置。
- source symbol 是函数内局部变量时，source anchor 改用首个静态赋值位置，并将该位置用于 CTPC source provenance 与 trace 校验。
- 静态图新增 tuple/list 元素索引和 `*args` 元素到形参绑定；CTPC 增加对应 transfer。
- kwargs wildcard sink transfer 允许证据明确指向 `**mapping` 时保留 tainted mapping fact。
- keyword sink transfer 现在按 keyword 名取实际参数。

## 验证

- 新鲜 9 例批测：3/9 闭环通过；DeepSeek 请求成功，`oracle_accessed=false`。
- trestle 46345 定向重测：1/1 闭环通过。
- trestle 46439 定向重测：1/1 闭环通过。
- Stata `*args` 证据图重建：source 到 sink 路径为 `log_file_name → log_name → args[1] → _execute_unix_like.log_name → log_file → commands → communicate(input)`；运行时重扫仍无 finding。
- `git diff --check` 通过。

临时批测原始文件位于 `/tmp/lapis-propagation-static-gate-nine/`。
