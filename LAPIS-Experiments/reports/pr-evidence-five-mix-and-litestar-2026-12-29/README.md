保存证据包

本目录只保留合同、review、阶段证据和验收产物，不收录原始诊断日志、重复 callgraph 或请求日志。

五个 MIX 案例的最终通过记录均使用保存的 CCEC/CTPC 合同和 review，在 Python 3.8.10 下重跑分析及最终验收。需要运行时身份路径的案例附有已接受的 probe seed。标准闭环和标准 trace validation 均通过；五例的 strict_actual_trace_accepted 均为 false。这些记录不证明 fresh contract generation 稳定。

Litestar round 3–6 均为 CCEC-only 闭环且 CTPC forced=0。四轮的输入、Evidence Pack 和 CCEC candidate 哈希不同。保留四轮报告作审计证据；round 6 另附紧凑阶段材料。Litestar 不需要 CTPC replay seed，因为通过轮次的 gate 跳过了 CTPC。
