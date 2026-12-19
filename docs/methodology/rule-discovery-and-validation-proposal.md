# LAPIS 端点规则生成、断链定位与独立验证方法

方法版本：2026-12-18。本文描述规则冻结、双向 corridor、CCEC/CTPC 分流和 LLM-B 独立审查的最新设计。

## 1. 研究目标与信息隔离

目标是在不向前期规则生成阶段提供目标 CVE 答案的条件下，自动生成入口点、Source 和 Sink 规则，再定位调用边或传播关系缺失，并用独立 LLM-B 审查候选。

前期 LLM-A 可以读取项目源码、依赖、导入、类型标注、装饰器和注册代码，以及固定的 CWE 信任边界、危险 API、框架知识和 YASA 规则格式。

前期 LLM-A 和规则审查 LLM-B 都不得读取目标 CVE 编号、公告、补丁、PoC、manifest 正确端点、人工完整路径和冻结评价 oracle。

规则冻结后，才能使用 CVE 资料或人工标注评价端点是否正确。CVE 信息参与规则修改时，该实验标记为“CVE 辅助配置后的链路恢复”，并与独立规则生成实验分开报告。

## 2. 总体流程

```text
项目源码与通用知识
        ↓
确定性候选提取
        ↓
LLM-A 生成入口、Source、Sink 规则
        ↓
结构与源码约束检查
        ↓
LLM-B 端点规则语义审查
        ↓
有界反馈给 LLM-A
        ↓
规则冻结
        ↓
YASA baseline
        ↓
Source 正向 + Sink 反向局部分析
        ↓
断链分类
   ┌────┴────┐
 CCEC       CTPC
   ↓          ↓
LLM-B       LLM-B
   └────┬────┘
        ↓
YASA 回灌与完整路径复核
        ↓
冻结后 CVE oracle 独立评价
```

## 3. 端点候选的确定性提取

LLM-A 不直接扫描整个项目自由生成端点。程序先建立项目索引：

- 所有函数、类、参数、返回值和字段；
- 所有调用表达式、接收者、位置参数和关键字参数；
- import alias、模块路径、类继承和覆盖方法；
- Web 路由、CLI 命令、任务、回调和事件注册；
- 外部输入 API 和通用危险 API。

入口点候选需要路由、CLI、回调、任务、插件或公开 API 的可检查注册依据。

Source 必须说明污点位置和信任边界，例如 `parameter.argN`、`return_value`、`receiver.field`、`mapping.keys[*]`。只凭变量名、参数名或函数名不能确认 Source。

程序遍历全部 AST Call 节点，再用 CWE 知识库生成多个 Sink 候选。Sink 位置必须区分 `argument.argN`、`keyword.name`、`receiver`、`receiver.constructor.argN` 和 `object.field`。例如 `Path(abs_path).open()` 的危险路径在 `Path` 构造参数和 `.open()` receiver 中，不是 `.open()` 的显式参数 0。

多个 Sink 候选全部保留。后续根据 Source–Sink 配对和双向局部分析排序，不在候选提取阶段强行选一个。

## 4. LLM-A 规则输出与确定性检查

LLM-A 输出与 YASA 无关的中间表示：

```json
{
  "entrypoint": {
    "file": "pkg/api.py",
    "function": "download",
    "registration_evidence": "@app.get('/download')"
  },
  "source": {
    "file": "pkg/api.py",
    "function": "download",
    "position": "parameter.filename",
    "trust_boundary": "HTTP query parameter"
  },
  "sink": {
    "file": "pkg/storage.py",
    "function": "read_file",
    "callee": "open",
    "position": "argument.arg0",
    "expression": "path"
  },
  "threat_kind": "path_traversal",
  "confidence": 0.86,
  "evidence_refs": ["pkg/api.py:12", "pkg/storage.py:41"]
}
```

规则编译器再转换为 YASA 规则。YASA 不能表达的位置标记为 `unsupported`，不得改写成语义不同的规则。

每条规则进入 LLM-B 前必须检查：

1. 文件、函数和 AST 节点存在；
2. 行号与表达式一致；
3. import alias 和限定 callee 一致；
4. 参数索引、关键字和 receiver 位置存在；
5. Source 有入口绑定或外部输入依据；
6. Sink API 与 CWE 类型一致；
7. 作用域路径与 staged dataset 一致；
8. YASA 能加载生成的规则。

## 5. LLM-B 端点规则语义审查与反馈

规则阶段的 LLM-B 判断入口、Source、Sink 是否符合角色定义、框架绑定、信任边界、危险 API 和精确污点位置。该阶段不要求为每条端点规则生成可执行正反例样例。结构合法性由程序检查，语义合理性由 LLM-B 审查。

LLM-B 查看候选规则、必要源码和同一套通用知识，不查看 LLM-A 的推理过程。独立规则生成实验中，它也不查看目标 CVE 答案。逐项输出：

```json
{
  "item_id": "sink-1",
  "verdict": "supported|contradicted|unknown",
  "issue_type": "wrong_argument|wrong_receiver|scope_too_broad|wrong_trust_boundary|missing_binding",
  "evidence_refs": ["pkg/storage.py:41"],
  "reason": "源码和参数绑定依据",
  "revision_constraints": ["将危险位置改为 receiver.constructor.arg0"]
}
```

规则阶段可以要求 LLM-B 指出反证或边界条件，例如固定常量、内部同名参数、错误 receiver 和无关框架函数，但这些是审查依据，不作为 CCEC/CTPC 的正反例测试协议。

反馈策略：

- `supported`：锁定该规则项，后续修订不得修改；
- `contradicted`：把反例、源码位置和修订约束反馈给 LLM-A；
- `unknown`：补充 import、类定义、注册关系或签名上下文后再审查；
- 调用错误或超时：重试调用，不视为规则错误。

最多三次修订。每次保存候选、结构检查、LLM-B 判决、prompt、模型版本和 SHA-256。重复规则指纹立即停止。所有规则项通过结构检查并被判为 supported 后冻结。达到预算仍有 unknown 时，以未解决状态冻结，不能计入成功。

## 6. baseline 与规则命中

冻结规则后运行 YASA，分别记录 `entryPointCount`、`markedSourceCount`、`rawMatchedSinkCount` 和 `findingCount`。

- Sink AST 锚点存在表示源码中有候选危险调用；
- `matchedSinkCount > 0` 表示 YASA 模拟执行访问到调用并匹配规则；
- `findingCount > 0` 表示危险位置在调用时带污点。

入口、Source 或 Sink 冻结锚点存在但 baseline 未匹配时，分类为 `insufficient_baseline_evidence`，先修复规则或分析器匹配，不能直接诊断为 connectivity/propagation gap。

## 7. 多 Source–Sink 配对和局部区间

对每个 Source `S` 和 Sink `K` 计算：

```text
F(S) = 通过已知 def-use 和调用边从 Source 正向可达的节点
B(K) = 从 Sink 危险位置沿反向 def-use 和反向调用关系可达的节点
U(S) = F(S) 中未解析目标的调用位置
T(K) = B(K) 中能够进入 Sink 依赖范围的函数定义
```

局部区间是程序图上的 Source–Sink corridor，不是源码行号区间。

### 7.1 Corridor 的定义

Corridor 不是额外的 Sink 定位方法。冻结规则先提供 Source 和 Sink 端点，corridor 再限定两个端点之间需要分析的局部程序图：

```text
冻结 Source 锚点 S
        ↓
Source 正向可达集合 F(S)
        ↓
正向边界 / 缺口
        ↓
Sink 反向依赖集合 B(K)
        ↓
冻结 Sink 锚点 K
```

`F(S)` 综合局部 def-use、YASA 已解析调用边和模拟执行证据。`B(K)` 从冻结 Sink 的危险参数、receiver 或字段开始，使用 AST def-use、返回值、调用者和反向调用关系构造。调用图断开时，`F(S)` 和 `B(K)` 可以不相交；断开的局部桥接位置就是候选修复区域。

Corridor 中应保留：

- Source 相关变量、字段和容器位置；
- Source 正向可达的函数与调用点；
- Sink 危险位置的反向定义链；
- 能进入 Sink 反向依赖范围的函数；
- Source 前沿上的 unresolved callsite；
- receiver、模块、继承、参数绑定和 guard 证据。

项目其他位置的 dangling call、同名函数和无关危险 API 不进入该 corridor。

### 7.2 同一 Sink 规范的两种观测状态

系统只维护一份冻结 Sink 规范，不为 CCEC 和 CTPC 维护两套不同 Sink。该规范有两个互补状态：

```json
{
  "static_anchor": {
    "file": "pkg/storage.py",
    "line": 41,
    "function": "read_file",
    "callee": "open",
    "position": "argument.arg0"
  },
  "runtime_observation": {
    "matched": true,
    "location": "pkg/storage.py:41",
    "tainted": false
  }
}
```

- `static_anchor` 由冻结规则和 AST 提供，即使 YASA 因调用断边没有执行到 Sink 也存在；
- `runtime_observation` 由 YASA 符号解释产生，说明分析器是否实际访问并匹配该 Sink，以及危险位置是否带污点。

这两类证据的用途不同：

| 阶段 | 主要 Sink 证据 | 原因 |
|---|---|---|
| CCEC | 静态 Sink 锚点 + 反向切片 | 调用边断开时，YASA 可能无法执行到 Sink |
| CTPC | YASA 实际匹配的 Sink + 污点状态 | 调用 corridor 已连通，需要定位数据事实丢失位置 |
| 最终评价 | 冻结 Sink 锚点 + 同一条 SARIF 路径 | 确认报告的是目标端点和顺序 |

`matchedSinkCount = 0` 时不能直接区分规则错误和调用不可达。系统应依次检查静态锚点、入口/Source 命中、Sink 文件解析、Source 正向边界和路径相关 unresolved callsite。

Source–Sink 配对评分：

| 证据 | 分值 |
|---|---:|
| CWE 数据类型兼容 | +3 |
| 同一入口调用上下文 | +3 |
| 正向与反向集合已相交 | +4 |
| 只缺一条可解释调用边 | +4 |
| receiver 类型或继承兼容 | +3 |
| 实参绑定到反向切片依赖的形参 | +3 |
| import/module 一致 | +2 |
| 只因同名匹配 | −4 |
| Sink 参数是固定常量 | −5 |
| callsite 不在 Source 正向集合 | 直接排除 |

每个入口和 CWE 保留 top-k Source–Sink 对。分值接近时并行分析，不强制选择单一 Sink。

## 8. 断链分类

| 证据状态 | 分类和行为 |
|---|---|
| 入口、Source 或 Sink 锚点不能被 baseline 匹配 | `insufficient_baseline_evidence`，修复分析配置 |
| baseline 已产生经端点验证的 finding | `no_gap_control` |
| `U(S)` 中存在具体 boundary callsite，目标函数属于 `T(K)` | `connectivity_gap`，运行 CCEC |
| 调用 corridor 连通，但参数、返回、字段、容器或库摘要传播中断 | `propagation_gap`，运行 CTPC |
| 同时存在路径相关调用边和传播缺失 | `mixed_case`，先 CCEC，重分析后运行 CTPC |
| 只有项目级 dangling edge，没有 Source–Sink 局部候选 | 不作为 CCEC 证据 |
| 候选过多且不能消歧 | `insufficient_evidence` |

更具体的决策顺序：

```text
静态端点是否合法？
  否 → 规则生成失败
  是
  ↓
入口和 Source 是否命中？
  否 → insufficient_baseline_evidence
  是
  ↓
YASA 是否实际匹配 Sink？
  否
  ├─ Source 前沿存在路径相关 unresolved callsite → CCEC
  ├─ 静态 Sink 锚点无效 → 修复 Sink 规则
  └─ 没有局部断边证据 → insufficient_evidence
  是
  ↓
Corridor 是否仍有路径相关调用断边？
  是 → CCEC 或 mixed_case
  否
  ↓
危险位置是否带 Source 污点？
  是 → finding
  否 → CTPC
```

## 9. CCEC 候选、LLM-B 审查和回灌

CCEC 候选边 `u → t` 必须满足 `u ∈ U(S)` 且 `t ∈ T(K)`，并检查 callee、模块、receiver 类型、继承、参数绑定、Source 相关实参、Sink 反向依赖和 guard。

LLM-A 只能排序或补充静态候选的 guard。新目标必须提供可检查的文件、行号和函数定义，否则记为 unknown。

LLM-B 为每条 CCEC 边构造正例和邻近反例。只有所有边均为 supported 才回灌 YASA。

回灌后要求：

1. `materializedMatched > 0`，证明 YASA 实际消费候选边；
2. Source 正向前沿跨过原 boundary callsite；
3. 若恢复完整 finding，结束；
4. 若调用边已消费但仍无 finding，反馈 `propagation_gap_after_ccec` 并进入 CTPC；
5. 若调用边未消费，修订 CCEC，不能转入 CTPC。

## 10. CTPC 的 Sink 定位和启动条件

CTPC 同时使用两类证据：

1. **冻结 Sink 锚点**：由规则和 AST 提供稳定的文件、函数、调用和危险位置，不依赖完整 Source→Sink 模拟路径；
2. **YASA 调用上下文证据**：确认调用 corridor 已连通，分析器能够进入 Sink 侧函数或调用上下文。

冻结规则不能替代 YASA 可达性判断。若 YASA 无法进入 Sink 所在函数，应继续修复调用图或分析配置，不能用 CTPC 跨越调用图缺口。

因此 CTPC 不需要重新扫描整个项目来选择 Sink，但仍需要冻结 Sink 规则。YASA 模拟执行到 Sink 后，CTPC 直接使用实际匹配位置和危险参数作为反向起点；冻结静态锚点用于检查 YASA 匹配的位置是否正确。若两者不一致，应先修复规则或分析器匹配，不生成 CTPC。

CTPC 启动条件：

```text
入口、Source、Sink 冻结规则有效
AND Source 与 Sink 调用 corridor 连通
AND 不存在未解决的路径相关 boundary callsite
AND YASA 实际访问并匹配冻结 Sink
AND baseline 或 post-CCEC 仍无完整污点路径
AND 存在参数、返回值、字段、容器或库摘要传播缺口
```

CTPC 候选包括实参到形参、形参到返回值、receiver/constructor 到字段、容器元素、字典 key/value、格式化、路径组合、第三方库摘要和 sanitizer 条件。

LLM-B 逐边构造正反例并审查。通过后回灌 YASA，并要求相应传播事实被消费。最终 SARIF 路径必须在同一条路径中按顺序包含冻结 Source 和 Sink。

## 11. CCEC/CTPC 正反例验证与完整链路确认

正反例验证用于调用边和传播边，不用于前期端点规则格式检查。

- CCEC 正例应体现指定 receiver、owner、callsite 和目标函数之间确实存在调用关系；反例应改变 receiver、owner、覆盖方法或参数绑定，使调用边不成立。
- CTPC 正例应体现输入事实传播到输出事实；反例应使用无关参数、字段、对象、容器位置或有效 sanitizer，使传播关系不成立。

LLM-B 的正反例判决只证明单条候选边是否有语义依据，不能单独证明完整 Source→Sink 路径已经恢复。完整链路需要同时满足：

1. LLM-B 对实际应用的 CCEC/CTPC 边判为 supported；
2. YASA 报告合同被消费，例如 `materializedMatched > 0` 或相应 CTPC 传播事实生效；
3. 重分析产生 finding；
4. 同一条 SARIF 路径按顺序包含冻结 Source 和 Sink；
5. 有中间检查点 oracle 时，同一路径按序覆盖这些检查点。

## 12. 冻结后 CVE 独立评价

规则、CCEC、CTPC 和最终报告冻结后，再加载目标 CVE oracle。评价：

- 入口、Source、Sink 的 precision、recall 和 F1；
- 规则加载和实际匹配率；
- 断链分类准确率；
- CCEC/CTPC 候选误接受、误拒绝和 unknown；
- 同一 SARIF 路径的端点和中间检查点匹配；
- 案例级 precision、recall、F1；
- 运行时间、模型调用次数和成本。

如果 LLM-B 在冻结前读取目标 CVE 资料并把结论反馈给 LLM-A，该流程属于 CVE 辅助规则配置。测量独立规则生成能力时，目标 CVE 资料只能在冻结后用于评价，oracle 评价失败不能反馈给同一测试案例后重新计算独立成绩。开发集失败可以用于改进通用知识、prompt 和静态约束，最终结果必须在未参与调试的项目级测试集上报告。

## 13. 当前实现状态

已经实现：

- 项目级 Python AST 入口、参数 Source、调用返回 Source 和通用 Sink 候选索引；
- 基于入口调用上下文的确定性 Source–Sink pair 生成与评分，LLM-A 只能选择 pair ID；
- 装饰器、Flask/FastAPI/Aiohttp/Django 风格注册调用、Click/Typer/Celery 风格入口、公开安全 API、receiver、constructor 和字段 receiver Sink 候选；
- 固定 CWE/Sink 知识和候选 ID 约束的 LLM-A 端点选择；
- 文件、角色、威胁类型、常量参数和候选引用的确定性检查；
- LLM-B 端点规则语义审查、有界反馈、规则指纹和冻结产物；
- 冻结端点中间表示到基础 YASA 参数型规则的编译；
- `generate-endpoint-rules` 独立命令行入口；
- `evaluate-endpoint-splits` 开发集/测试集独立端点评估命令；
- `export-endpoint-predictions` 从冻结规则导出候选级 entrypoint/source/sink 预测标签；
- `diagnose-baseline-stability` 比较重复 baseline 的文件形状和端点计数，识别规则匹配或符号解释不稳定；
- `run-benchmark-suite --endpoint-baseline-replicas N` 自动执行 N 次最终规则 baseline，并将稳定性状态写入 suite；
- 大型项目端点索引使用每文件源码行缓存和预计算函数范围，避免重复 AST 全树扫描；
- LLM-A 仅接收 top-k 确定性 Source–Sink pair 和关联端点，完整候选索引保留为冻结与评价产物；
- LLM-B 判为 `unknown` 或 `contradicted` 的 pair 在下一轮规则生成中从候选池排除，防止重复错误选择；
- benchmark 默认先运行人工 `final-sink-only.json`，仅在端点实际匹配不足时回退自动端点规则；未解决的自动规则冻结为证据不足，不覆盖人工规则；
- 回退前静态 probe 区分规则锚点不存在与 YASA runtime 未到达，分别触发端点重定位或调用 corridor/稳定性诊断；
- `endpoint_baseline_action` 记录 `regenerate_endpoint_rules`、`diagnose_yasa_runtime` 或 `continue`，避免对 runtime 问题重复生成端点规则；
- `runtime_endpoint_diagnosis` 细分入口、Source、Sink runtime 未匹配和 baseline 不稳定；批测可通过 `<case_id>.json` CVE context 启动显式辅助规则模式；
- propagation 分类在没有 Source-rooted 或路径相关调用断边时直接进入 CTPC，不因未证实的局部候选阻塞；
- 支持显式 CVE 辅助规则配置模式，规则冻结产物标记为 `cve_assisted`，不得与独立规则生成结果混合；
- CVE 辅助模式由 LLM-B 在 top-k pair 中选择一个 `pair_id`，LLM-A 仅编译该 pair，随后 LLM-B 再审查规则位置与作用域；
- pair 可达性按入口缓存，并按入口预筛 Source/Sink，避免大型项目对每个三元组重复图搜索；
- 四类路由与 CCEC/CTPC 消费闭环测试，覆盖 no-gap、connectivity、propagation、mixed 路径；
- `audit-benchmark-suite` 按四类审计规则冻结、baseline 命中、路由、LLM-B 审查、合同消费和 trace 闭环；
- suite 审计从 preparation baseline 读取端点命中，从最终重分析报告读取 CCEC/CTPC 消费，避免阶段证据混淆；
- 三层以内项目包装 Sink 摘要，从包装函数参数到已知危险 API 的直接传递中生成调用点 Sink 候选；
- 基于函数参数类型标注的动态 receiver 消歧，从多个同名方法中选择与 receiver 类型匹配的包装 Sink；
- baseline 调用图中的 bounded symbolic callsite 上下文，在规则命中失败后的修订轮提供给 LLM-A/LLM-B；
- `Depends`、`Provide`、`Inject` 依赖工厂返回类型恢复，用于无直接参数标注的 receiver 消歧；
- `import x as y`、`from x import y as z` 模块别名归一化，用于直接 Sink、包装 Sink 和调用图候选；
- 跨模块依赖工厂的显式或构造器返回类型恢复；
- 类继承、模块级单例、`self.field` 与局部字段别名的 receiver 类型恢复；
- 正式 CCEC/CTPC 的 LLM-B 逐边正反例审查；
- CCEC 消费后按 runtime feedback 转入 CTPC；
- 全局 dangling call 不再单独触发 CCEC；
- CTPC 静态候选语法一致性过滤和去重；
- 源码 staged copy、路径评分和独立评估修复；
- 离线规则质量、失败归因和消融评估模块。

尚需实现和验证：

- 自动端点规则与正式 benchmark 准备、baseline 和失败反馈的集成；
- 没有类型、构造器或调用图证据的动态 receiver 候选提取；
- 更完整的赋值型字段 Sink 和框架特定字段语义；
- 更完整的跨过程正向/反向 def-use 切片；
- 规则生成模块在冻结测试集上的独立 precision/recall；
- 分类修复后的完整 30 例复测。

## 14. 文献依据

- [IRIS, ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/file/582d4e27fa24168f3af1f4582655034b-Paper-Conference.pdf)：API 候选提取与 LLM Source/Sink 规格推断。
- [SemTaint](https://arxiv.org/abs/2601.10865)：Source/Sink、调用边和传播摘要分阶段提取。
- [LLMCaPLENS, ASE 2025](https://yuanxzhang.github.io/paper/LLMTaint-ase25.pdf)：正负污点测试与独立数据流事实验证。
- [Soundness Checking of Taint Flow Models](https://arxiv.org/abs/2609.28750)：LLM 传播模型与独立程序分析检查。
