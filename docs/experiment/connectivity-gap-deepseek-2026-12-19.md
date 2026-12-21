# connectivity_gap DeepSeek 批量测试复核

本批针对 20 个正式 `connectivity_gap` benchmark，使用 DeepSeek Chat 和 oracle-blind `run-benchmark-suite` 流程。汇总数据见 [benchmark_suite_report.json](../../LAPIS-Experiments/reports/connectivity-gap-deepseek-2026-12-19-final/benchmark_suite_report.json)，逐例产物在同目录的 `reports/`、`runs/` 和 `promoted/` 下。

## 结果

| 指标 | 结果 |
|---|---:|
| benchmark 总数 | 20 |
| 完整端到端报告 | 18 |
| 首轮 closure gate 通过 | 8/20（40%） |
| 六个 CCEC 案例修复后通过 | 6/6 |
| 更新后 closure gate 通过 | 14/20（70%） |
| 更新后完整运行样本通过 | 14/18（77.8%） |
| 更新后完整运行但 gate 未通过 | 4 |
| 运行错误或超时 | 2 |

首轮 8/20 的旧结果已由六个 CCEC 案例的修复重测覆盖：LlamaIndex、setuptools、Pipecat、BentoML、LangGraph、Docling Graph 均报告 finding 并通过 closure。更新后的 closure 通过率是 **14/20 = 70.0%**；18 例完整运行中是 **14/18 = 77.8%**。这些是流程/检测产出率，**不是漏洞检测正确率**。本批没有冻结官方完整 source-to-sink oracle 评估，accuracy、precision、recall 仍是**未评估**，不是 0%。

更新后，18 个完整结果中 14 例最终报告 finding 且 closure gate 通过；4 例最终为 `no_finding`。另有 2 例超时，没有可评估的最终结果：

| Case | 状态 | 原因 |
|---|---|---|
| `cve-2026-42031-ckan` | 超时 | 干净目录复跑后，post-CCEC YASA 扫描超过 180 秒，未生成 `scan_summary.json`。YASA 已完成约 166 秒预处理并进入分析阶段。 |
| `cve-2026-42351-pygeoapi` | 超时 | 干净目录复跑时 baseline YASA 扫描超过 180 秒，没有生成 `scan_summary.json`。此前 `--resume` 还遇到旧 baseline 产物保护；干净重跑确认根因是扫描超时。 |

## 20 例逐例结果

| Case | Baseline | Final | Closure | Attempts | 主要 gate 失败项 |
|---|---|---|---:|---:|---|
| `cve-2021-4472-openstack-mistral` | no_finding | finding | passed | 2 | — |
| `cve-2023-24816-ipython` | no_finding | finding | passed | 1 | — |
| `cve-2023-43804-urllib3` | no_finding | no_finding | failed | 3 | final_finding, CCEC materialization, trace |
| `cve-2023-5752-pip` | no_finding | finding | passed | 1 | — |
| `cve-2024-27758-rpyc` | no_finding | no_finding | failed | 3 | final_finding, CTPC forced finding, trace |
| `cve-2024-51751-gradio` | no_finding | finding | passed | 1 | — |
| `cve-2024-55587-python-libarchive` | no_finding | no_finding | failed | 3 | final_finding, CTPC forced finding, LLM-B review, trace |
| `cve-2025-27520-bentoml` | no_finding | no_finding | failed | 0 | baseline matched no source/sink/entrypoint; final finding, trace |
| `cve-2025-3108-llama-index` | no_finding | finding | passed | 1 | 六例 CCEC 修复重测通过 |
| `cve-2025-47273-setuptools` | no_finding | finding | passed | 2 | 六例 CCEC 修复重测通过 |
| `cve-2025-47782-motioneye` | no_finding | finding | passed | 1 | — |
| `cve-2025-62373-pipecat` | no_finding | finding | passed | 1 | 六例 CCEC 修复重测通过 |
| `cve-2026-24123-bentoml` | no_finding | finding | passed | 1 | 六例 CCEC 修复重测通过 |
| `cve-2026-27794-langgraph` | no_finding | finding | passed | 2 | 六例 CCEC 修复重测通过 |
| `cve-2026-31978-motioneye` | no_finding | finding | passed | 1 | — |
| `cve-2026-42031-ckan` | not completed | error/timeout | — | — | post-CCEC YASA timeout at 180s |
| `cve-2026-42351-pygeoapi` | not completed | error/timeout | — | — | baseline YASA timeout at 180s |
| `cve-2026-43901-wireshark-mcp` | no_finding | finding | passed | 1 | — |
| `cve-2026-44520-docling-graph` | no_finding | finding | passed | 2 | 六例 CCEC 修复重测通过 |
| `cve-2026-55488-motioneye` | no_finding | finding | passed | 1 | — |

Failure checks overlap. In the updated 18 completed cases, `final_finding` and `trace_validation_accepted` each fail 4 times; CCEC materialization fails once; CTPC forced finding fails twice and CTPC LLM-B review once. Per-case retest reports and failure codes are in [benchmark_suite_report.json](../../LAPIS-Experiments/reports/connectivity-gap-deepseek-2026-12-19-final/benchmark_suite_report.json). The six-case CCEC retest aggregate is [here](../../LAPIS-Experiments/reports/connectivity-six-ccec-retest-2026-12-20/benchmark_suite_report.json).

## 为什么首轮出现 20 个失败

首轮所有样本都在 YASA 启动时失败：`npx tsx` 试图创建 `/tmp/tsx-1000/*.pipe`，受限运行环境返回 `EPERM`。所以最初的 0/20 是启动故障，不能解释为模型正确率为 0%。YASA 入口现改用 `node --import tsx`，在同一环境内复跑已能正常启动。

另外修正了 BentoML manifest 的嵌套 PoC 路径解析。原先 `poc_dir: dataset/poc` 与 `poc/<file>` 锚点组合后会重复拼接 `poc`，导致引用文件找不到。现在 promotion 能定位并暂存该文件；该案例之后仍因 baseline 未检出 finding 而未通过 gate。

LangGraph 和 CKAN 的静态 CCEC 证据分析也暴露出 Python 3.8 的性能热点：原逻辑对每个调用节点重复提取源码片段，并解析与目标属性无关的文件。现已先按目标属性所在源码行筛选，再解析候选调用。LangGraph 用优化后的代码完成了分析；CKAN 的最终 YASA 复扫和 PyGeoAPI 的 baseline 扫描仍超过 180 秒限制。

单例命令遇到 baseline 超时时，曾因缺少 `scan_summary.json` 仍调用证据构建而抛出文件不存在异常。现在仅在 baseline summary 存在时构建该证据，能保留原始超时结果并正常结束命令。

## 后续需要处理

若要拿到完整 20 例闭环结果，需要给 CKAN 和 PyGeoAPI 设置更长的单次 YASA 超时再复跑。之后还需运行冻结 oracle 评估，才能报告检测正确率。

## 分类硬门槛复核（2026-12-20）

针对 RPyC 和 python-libarchive 的误路由，分类器增加了 source-rooted 候选检查，并收紧 CTPC 门槛。CTPC 需要完整锚定的 source-to-sink corridor；若 corridor 未提供，则要求 baseline 两端命中、上下文相关，且没有 source-rooted 缺边候选或 path-relevant symbolic callee。显式 corridor 未锚定或仍有 source-frontier dangling edge 时，不用 baseline 上下文标记覆盖该断点。

用原始盲测 evidence gate 重新运行分类器后，RPyC 和 python-libarchive 均改判为 `connectivity_gap`，下一步为 CCEC；这与事后读取 manifest 得到的预期分支一致。19 个有 gate 产物的案例中，16 个分到 `connectivity_gap`，urllib3 和 CKAN 两例因缺少足够的 source-rooted 路径证据而暂缓，BentoML（CVE-2025-27520）因 baseline 没命中 source、sink 和 entrypoint，标为 `insufficient_baseline_evidence`；PyGeoAPI 超时前没有生成 gate，未参与这次重分类。重分类只使用盲测 evidence 和 case source 锚点，没有读取 manifest 标签来决定路由。逐例输出见 [classification-recheck-2026-12-20.json](../../LAPIS-Experiments/reports/connectivity-gap-deepseek-2026-12-19-final/classification-recheck-2026-12-20.json)。

分类/CCEC targeted 单测 22 项通过；这验证了门槛和契约解析行为，不代替全类别 held-out 集合上的误分率评估。
