# 11 例 MIX 冻结证据复跑

本目录保存 11 例的便携 case、规则、基线摘要、CCEC/CTPC 合同与 review、阶段证据，以及归档时的标准闭环结果摘要。复跑会重新执行 YASA 和 closure/trace gate；使用冻结 review，不调用 LLM API。

## 数据集与证据

回放包不重复保存完整案例源码。每例从仓库内 LAPIS-Experiments/benchmarks/mixed_case/<case-id>/ 的 source_dir 和 poc_dir 构建，再应用清单声明的 overlay 与排除项。五个曾准备完整快照的案例已逐文件与仓库源码比对，文件集合和内容都一致，因此快照副本已移除。

回放前会按 manifest 计算每例完整输入树的 SHA-256。源码、PoC、overlay 或声明的排除项不匹配时，流程会停止并报告指纹错误。HTTP 文件的换行字节会保留；其他文本文件按规则规范化 CRLF/LF。Docling 案例附带审核过的静态数据流 proof；回放器会把它复制到准备好的 case 输入目录。

## 复跑

使用 Python 3.8.10，并按仓库说明准备 Python、Node、YASA/UAST 依赖。在仓库根目录执行：

    PYTHONPATH=LAPIS-Core/src python LAPIS-Core/tools/replay_mix_eleven_closed_loop.py       --uast-sdk-path LAPIS-Tool/deps/uast4py/uast4py       --out-root /tmp/lapis-mix-eleven-replay       --timeout-seconds 300

可用 --case-id <case-id> 只复跑单例。输出目录须尚不存在或为空。每例通过条件为 final_result=finding、closure_validation.accepted=true 且 closure_validation.trace_validation.accepted=true。strict_actual_trace_accepted 会单独记录，不属于当前标准 gate。

## 文件说明

- cases/<id>/：便携输入、规则、基线摘要、合同、review、阶段证据和必要 overlay
- cases/<id>/docling-static-dataflow-proof.json：Docling 的已审核静态路径证明
- previous-results/：证据包生成时归档的标准验收结果摘要
- manifest.json 与 SHA256SUMS：案例清单、输入树指纹和材料校验值

归档结果对应生成时保存的证据和环境；它不保证后续环境下的新鲜复跑必然通过。新鲜复跑以本次生成的 end_to_end_report.json 为准。
