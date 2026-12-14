# LAPIS: 实验方案设计

> 版本更新：2026-12-14。本文档以本地与远端 `origin/main` 一致的 12.13 benchmark 为准。当前 benchmark 共 100 个真实数据集；`cases/` 是实验入口/元数据，不重复计数。

## 当前实验实现状态

当前实验分为两个严格隔离阶段：

### 阶段 A：oracle-blind inference

```text
benchmark manifest + source/sink 规则
→ YASA baseline
→ 静态 Evidence Pack
→ gap diagnosis
→ DeepSeek 生成 CCEC/CTPC
→ CCEC/CTPC 三分验证
→ contract 注入并重新分析
→ runtime feedback/retry
→ trace validation
→ closure gate
→ SHA-256 freeze
```

推断阶段不读取 hidden oracle、expected chain 或预置 contract。source/sink 只作为分析边界，不提供中间正确链路。

### 阶段 B：post-freeze correctness evaluation

```text
冻结 inference report
→ SHA-256 校验
→ deterministic oracle comparison
→ source-to-sink chain 顺序比较
→ 独立 LLM-B judge
→ 输出最终正确性报告
```

阶段 B 的 oracle 不得反馈回阶段 A。

当前四类小型 smoke case 已使用统一 closure gate 测试；完整 benchmark 需要使用 `run-benchmark-suite` 批量执行。

## 1. 实验总体目标

LAPIS 面向静态污点分析中的 under-propagation 问题，提出基于大模型的污点传播契约增强框架。

核心思想：

1. 利用静态分析证据定位污点传播缺失位置；
2. 利用 LLM 生成调用边契约 CCEC（Call-Edge Contract）；
3. 利用 LLM 生成传播契约 CTPC（Taint Propagation Contract）；
4. 利用 must-flow / must-not-flow / must-kill 三分验证机制过滤错误契约；
5. 将验证后的契约注入静态分析器，恢复完整 source-to-sink 路径。

实验需要回答四个核心问题：

- RQ1：LAPIS 是否能够有效恢复真实漏洞检测能力？
- RQ2：LAPIS 的核心组件是否真正贡献于性能提升？
- RQ3：不同 LLM 后端是否影响 LAPIS 性能，框架是否具有模型鲁棒性？
- RQ4：LAPIS 是否能够在真实世界项目中发现新的安全问题？

---

# 2. Research Questions

# RQ1: Effectiveness on Known Vulnerabilities

## Research Question

**RQ1: How effectively can LAPIS recover vulnerability paths missed by baseline static taint analysis?**

## 研究目标

验证：

- LAPIS 是否提升漏洞检测召回率；
- LAPIS 是否恢复 YASA 漏报漏洞；
- LAPIS 是否能够恢复完整 source-to-sink 污点传播链。

---

## 数据集

### LAPIS-CVE Benchmark

目标：

12.13 benchmark 中的 100 个真实数据集。

来源：

- CVE Database；
- GitHub Security Advisory；

数据分类：


| Category | Number | 盲测路由 |
|---|---:|---|
| connectivity_gap | 19 | CCEC |
| propagation_gap | 34 | CTPC |
| mixed_case | 23 | CCEC → CTPC |
| no_gap_control | 24 | baseline/no-repair |
| Total | 100 | - |

统计口径：只统计 benchmark case 根目录存在 `manifest.json` 的数据集；排除 `_TEMPLATE_CASE`，不把 `LAPIS-Experiments/cases` 重复加入。


---

## Baseline

### YASA

原始静态污点分析工具。

### Full LAPIS

完整流程：

```
YASA
 ↓
Evidence Extraction
 ↓
Gap Diagnosis
 ↓
CCEC / CTPC Generation
 ↓
Validation
 ↓
Contract Injection
 ↓
Re-analysis
```

---

## 指标

- Detected CVEs；
- Recall；
- Precision；
- F1；
- Complete Path Recovery；
- Closure Acceptance Rate；
- CCEC/CTPC 三分验证通过率；
- Source-to-sink Chain Match；
- LLM-B 独立判断通过率；
- False Positive。

---

## 表格设计

### Table 1 Dataset Statistics


| Vulnerability Type | CWE     | Projects | CVEs | Connectivity Gap | Propagation Gap | Mixed Gap |
| ------------------ | ------- | -------- | ---- | ---------------- | --------------- | --------- |
| SQL Injection      | CWE-89  |          |      |                  |                 |           |
| Command Injection  | CWE-78  |          |      |                  |                 |           |
| Path Traversal     | CWE-22  |          |      |                  |                 |           |
| Deserialization    | CWE-502 |          |      |                  |                 |           |
| Total              | -       |          | 100  |                  |                 |           |


### Table 2 Overall Detection Results


| Method | Detected CVEs | Recall | Precision | F1 | Path Recovery | Closure Rate | Chain Match |
|---|---:|---:|---:|---:|---:|---:|---:|
| YASA | | | | | | n/a | n/a |
| LAPIS | | | | | | | |


# RQ2: Component Effectiveness and Ablation Study

## Research Question

**RQ2: How much does each component contribute to LAPIS effectiveness?**

## 研究目标

验证：

- Evidence 是否减少 LLM 幻觉；
- CCEC 是否恢复调用关系；
- CTPC 是否恢复传播语义；
- Validation 是否减少错误传播；
- 分阶段修复是否提升复杂案例效果。

---

## 消融设置


| Configuration | Removed Component |
|---|---|
| Full LAPIS | None |
| w/o Evidence | Static Evidence |
| w/o CCEC | Call-edge Contract |
| w/o CTPC | Propagation Contract |
| w/o Validation | Three-way Validation |


---

## 指标

- Recall；
- Precision；
- F1；
- Path Recovery；
- False Positive；
- LLM Calls。

---

## Table 3 Ablation Study


| Configuration | Recall | Precision | F1 | Path Recovery | FP |
|---|---:|---:|---:|---:|---:|
| Full LAPIS||||||
| w/o Evidence||||||
| w/o CCEC||||||
| w/o CTPC||||||
| w/o Validation||||||


# RQ3: Robustness across Different LLM Backends

## Research Question

**RQ3: How does the choice of LLM backend affect LAPIS performance?**

## 研究目标

验证：

- LAPIS 是否依赖某一个特定 LLM；
- 不同模型生成契约质量差异；
- 静态证据和验证机制是否能够稳定约束不同模型。

---

## 数据集

由于多模型运行成本较高：

从 RQ1 的 100 个 CVE 中抽取：

20-30 个代表性案例。

选择原则：


| Gap Type         | Number |
| ---------------- | ------ |
| Connectivity Gap | 8-10   |
| Propagation Gap  | 8-10   |
| Mixed Gap        | 5-10   |


保证：

- 不同 CWE；
- 不同项目；
- 不同难度。

---

## LLM模型


| Model             | Description |
| ----------------- | ----------- |
| DeepSeek-chat | 当前主实验 generator/judge 后端 |
| 其他 OpenAI-compatible 模型 | 可选 robustness 对照后端 |


---

## 控制变量

所有模型：

- 相同 prompt；
- 相同 evidence；
- 相同 candidate；
- 相同 validation；
- 相同输出格式。

---

## 指标

- Contract Accuracy；
- Validation Pass Rate；
- Path Recovery；
- Token Cost；
- Latency。

---

## Table 4 LLM Backend Comparison


| Model | Contract Accuracy | Triple Pass | Path Recovery | Cost |
|---|---:|---:|---:|---:|
| DeepSeek-chat|||||
| Other backend|||||


---

# RQ4: Real-world Vulnerability Discovery

## Research Question

**RQ4: Can LAPIS discover security issues in previously unseen real-world projects?**

## 研究目标

验证：

- LAPIS 是否具有实际漏洞发现能力；
- 是否能够应用于未参与 benchmark 的真实项目。

---

## 数据集

选择：

20-50 个真实开源项目。

要求：

- 未出现在 CVE Benchmark；
- 持续维护；
- Python项目；
- 具有一定规模。

---

## 实验流程

```
Real Project

↓

YASA Analysis

↓

LAPIS Enhancement

↓

New Findings

↓

Manual Validation

```

---

## 人工分类


| Category                | Description |
| ----------------------- | ----------- |
| Confirmed Vulnerability | 已确认漏洞       |
| Valid Risky Flow        | 有风险传播路径     |
| Sanitized               | 已被安全机制阻断    |
| False Positive          | 错误结果        |
| Unknown                 | 无法确认        |


---

## 指标

由于没有完整 Ground Truth：

不计算 Recall。

使用：

- New Findings；
- Confirmed Issues；
- Precision；
- False Positive。

---

## Table 5 Real-world Evaluation


| Project   | LOC | YASA Findings | LAPIS Findings | Confirmed | FP  |
| --------- | --- | ------------- | -------------- | --------- | --- |
| Project A |     |               |                |           |     |
| Project B |     |               |                |           |     |
| Project C |     |               |                |           |     |
| Total     |     |               |                |           |     |


# 3. SANER Evaluation章节结构

## 3.1 闭环验收标准

单个 case 只有同时满足以下条件，才计为 `closure_accepted=true`：

```text
oracle_accessed == false
需要 CCEC 时 materializedMatched > 0
需要 CTPC 时 forcedFindings > 0
CCEC/CTPC 三分验证 accepted
trace_validation.accepted == true
final_result == finding（no_gap_control 除外）
```

CCEC 三分验证为 must-link / must-not-link / must-kill；CTPC 三分验证为 must-flow / must-not-flow / must-kill。验证失败只能触发 bounded feedback retry，不能直接把 finding 计为成功。

## 3.2 正确性评估与盲测隔离

盲测 inference report 生成后写入 SHA-256 digest 并冻结。hidden oracle 和独立 LLM-B judge 只能在 freeze 之后运行。最终正确性同时报告：

```text
blind closure success
classification correctness
executed repair-order correctness
source-to-sink chain match
official-CVE consistency
```

LLM-A 负责 evidence-based contract inference；LLM-B 只负责 post-freeze chain judgement，不修改 contract，也不反馈回 inference。

## 3.3 批量实验入口

100 个 benchmark 使用：

```bash
PYTHONPATH=LAPIS-Core/src python3 -m lapis run-benchmark-suite \
  --benchmarks-root LAPIS-Experiments/benchmarks \
  --out-dir LAPIS-Experiments/reports/full-blind-suite \
  --tool-dir LAPIS-Tool \
  --uast-sdk-path external-tools/YASA-Engine-upstream/uast4py-linux-amd64 \
  --llm-auto --base-url https://api.deepseek.com/v1 --model deepseek-chat
```

批量 suite 只执行 oracle-blind inference；`evaluate-frozen-suite` 和 `judge-frozen-result` 属于独立的 post-freeze evaluation。

```
5 Evaluation

5.1 Dataset and Experimental Setup


5.2 RQ1:
Effectiveness on Known Vulnerabilities


5.3 RQ2:
Component Effectiveness and Ablation


5.4 RQ3:
LLM Backend Robustness


5.5 RQ4:
Real-world Vulnerability Discovery

```

---

# 4. 正文推荐表格

正文保留：

1. Dataset Statistics
2. Main Detection Results
3. Gap Type Recovery
4. Ablation Study
5. LLM Backend Comparison
6. Real-world Evaluation

附录：

- CVE详细结果；
- Contract字段准确率；
- Prompt；
- LLM输出。

---

# 总结

四个RQ形成完整实验闭环：

RQ1：
证明 LAPIS 是否有效；

RQ2：
证明 LAPIS 为什么有效；

RQ3：
证明 LAPIS 是否依赖特定 LLM；

RQ4：
证明 LAPIS 是否具有真实应用价值。

该结构更符合 SANER/ICSE/FSE 软件分析论文的实验组织方式。
