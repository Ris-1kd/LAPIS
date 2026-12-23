# propagation_gap 静态图 gate 九例闭环复核（2026-12-22）

本轮只复核原先被静态 source-to-sink 图 gate 拦截的 9 个 benchmark。所有定向批次均为 DeepSeek blind inference，`oracle_accessed=false`。最终 **9/9 闭环通过**：每例都产出 finding，静态图覆盖通过，source/sink trace 验证通过。

## 逐例修复类型

| Benchmark | 断开的传播语义 | 本轮证据/结果 |
|---|---|---|
| `cve-2025-51480-onnx` | inline mapping key/value loop、对象字段存储/读取、构造器返回属性 | 增加带 key 的 heap field summary：source location 写入 `tensor.external_data["location"].value`，构造器读到 `info.location`，再进入路径拼接和 `open`。新鲜重测闭环通过。 |
| `cve-2026-23949-jaraco-context` | 上下文管理器工厂返回值到 receiver | `tarfile.open(fileobj=req) as tf` 的输入到 archive receiver 绑定。新鲜重测闭环通过。 |
| `cve-2026-33057-mesop` | 文件内容持久化后被动态执行 | 以相同的 f-string 路径匹配 `open(..., "w")`、`file.write(code)` 和 `execute_module(module_path=...)`；在 source-origin fact 下于执行边界生成 finding。新鲜重测闭环通过。 |
| `cve-2026-41140-poetry` | 上下文管理器工厂返回值到 receiver | `ZipFile(source)` / `tarfile.open(source) as archive` 到 `archive.extractall`。新鲜重测闭环通过。 |
| `cve-2026-46345-compliance-trestle` | 局部 source 位置、跨方法参数绑定和路径 receiver | 将 `output_path` source anchor 从方法定义行归一到实际赋值行；补充实参/形参和输出路径 receiver transfer。定向重测闭环通过。 |
| `cve-2026-46439-compliance-trestle` | `**kwargs` mapping values 到 render sink | 增加动态 mapping key `*` 的 source-fact transfer，并在 sink 按 mapping 事实消费。定向重测闭环通过。 |
| `cve-2026-47708-stata-mcp` | tuple item、`*args` 位置绑定和 sink keyword | 拆出 `args[1] → log_name`，并将 `input=commands` 作为 keyword sink 处理。定向重测闭环通过。 |
| `cve-2026-52830-fast-mcp-telegram` | f-string 路径传递和 receiver sink | 支持 `Path / f"{token}.session"` 到 `session_path.is_file()` receiver。新鲜重测闭环通过。 |
| `cve-2026-57516-ray` | closure capture、generator yield、循环解包、mapping value 和 callback | 建图覆盖 `stream → tar iterator → yielded data → sample mapping → decoder callback → pickle.loads`；静态 transfer contract 和运行时 finding trace 均通过。新鲜重测闭环通过。 |

## 改进的通用方法

- 保留容器和迭代结构：tuple index、mapping key/value、generator yield field、iterable item 不再都折叠为一个标量变量。
- 支持嵌套函数 closure capture 和静态 callback 绑定，覆盖 retry wrapper 与 decoder callback。
- 把 CTPC transfer 绑定到 source-located AST 证据；运行时仍需看到 source-rooted fact，sink 的静态图证明不能单独制造 finding。
- 支持带具体路径相等证据的文件写入到动态执行 transfer，以及带 key 约束的对象字段往返。
- 多行调用的静态证据按 source span 匹配；callee 只在短名/限定名能够对应时放宽匹配。

## 验证摘要

- 九例新鲜批次初版为 3/9；逐项修复并重测后 9/9 闭环通过。
- ONNX、Mesop、Ray、Stata 的定向运行均产出 finding；ONNX、Ray trace 均通过，Mesop 与 Stata 的最终批次 closure validation 也通过。
- `python -m py_compile`、TypeScript `tsc --noEmit` 和 `git diff --check` 通过。
- 批次原始输出保存在 `/tmp/lapis-propagation-static-gate-nine/`。

## 后续定向复核

在九例通过后，继续检查 AIT Core 和 LlamaIndex 两个旧 CTPC 失败：

| Benchmark | 闭环 | 初判 | 备注 |
|---|---:|---|---|
| `cve-2026-47731-ait-core` | 通过 | `propagation_gap` | CTPC-only 消融（不加载 CCEC）仍产出 finding，source/sink trace 接受；先前仅按执行顺序判成 mixed 不充分，已改回 propagation_gap。PR 12.23 证据重诊断也预测 propagation_gap。 |
| `cve-2025-1753-llama-index` | 通过 | `propagation_gap` | 将 CTPC 合同限制到 exact static source-to-sink path 后，独立审查接受，finding/trace/gate 均通过。 |

因此当前**这 11 个已定向复测案例均有闭环 finding/trace 证据**；原先静态图 gate 的 9 例为 9/9。AIT Core 和 LlamaIndex 在 PR 12.23 下的 evidence-only 重新诊断都预测 propagation_gap。AIT Core 的 CTPC-only 消融产出 1 条 finding，source/sink trace 接受；其旧的完整 E2E 记录先执行了 CCEC，但不能据此认定 CCEC 必需。11 例 trace 均未报告 endpoint mismatch；Trestle 46345、Stata 和 LlamaIndex 各输出 2 条通过 trace 的 finding，仍需去重审计。

这个 100% 只覆盖上述定向案例，不代表 23 个 propagation_gap benchmark 全量通过率；尚未对全量 23 例重跑。
