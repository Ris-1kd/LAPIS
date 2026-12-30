# 11 例 MIX 冻结证据复跑

本目录保存 11 例的便携 case、规则、基线摘要、CCEC/CTPC 合同与 review、阶段证据，以及最近一次标准闭环结果摘要。复跑会重新执行 YASA 和 closure/trace gate，冻结 review 模式不调用 LLM。

## 目录与源码

完整项目源码快照不再重复打包。回放器从仓库内对应的 LAPIS-Experiments/benchmarks/mixed_case/<case-id>/ 读取 manifest 指定的 source_dir 与 poc_dir，再应用本目录中少量与冻结快照不同的文件。每例通过 SHA-256 校验重建后的完整输入树；换行符差异会先统一为 LF。源码或数据不匹配时，回放会停止并报告指纹错误。

## 复跑

使用 Python 3.8.10，并按仓库自身说明安装 Python 与 YASA/UAST 依赖。在仓库根目录执行：

    PYTHONPATH=LAPIS-Core/src python LAPIS-Core/tools/replay_mix_eleven_closed_loop.py \
      --uast-sdk-path LAPIS-Tool/deps/uast4py/uast4py \
      --out-root /tmp/lapis-mix-eleven-replay

可以重复传入 --case-id 只跑选定案例；不传时运行 manifest 中全部 11 例。输出目录须为空或尚不存在。每例通过条件是 final result 为 finding、closure_validation.accepted=true 且 closure_validation.trace_validation.accepted=true。strict_actual_trace_accepted 单独记录，不属于当前标准 gate。

## 文件说明

- cases/<id>/：便携输入、规则、基线摘要、保存的合同、review 与阶段证据
- cases/<id>/dataset-overlay/：只含与仓库 benchmark 输入不同的少量文件
- previous-results/：本地最近一轮的标准闭环结果摘要
- manifest.json 与 SHA256SUMS：案例清单、输入树指纹和材料校验