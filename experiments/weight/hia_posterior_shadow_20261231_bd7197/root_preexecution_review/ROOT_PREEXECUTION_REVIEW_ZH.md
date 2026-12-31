# Posterior shadow 根审阅：执行前源码与接口

已对九份固定源码作独立静读，并核对既有十份原生库、源码、构建、资格和 oracle 的完整 SHA/字节数。此审阅没有读取新面板记录，没有 native、head、状态或 seed 调用。

## 源码结论

当前实现保持同一 guarded target，stage 后实际读取其 F32 view，以两行 F64 点积再作差评分；parent、candidate、restored 三阶段分别记账。完整正常单元计划 9216 次 head、18432 个输出点积、4 次 field96 和 14 次 Q16，任何部分失败保留实际计数。原十二门不可被组合 law 的平均改善覆盖。

新 law 明确以已存行标签构造，按 float(c/2)-1.25 或 float(sum(c)/12)-1.25 顺序生成；组合 law 不是随机场景混合。Q16 的完整输出位与固定 oracle 比较，另用精确算术核存储 binary64 law 的方向。来源、字段、协议、原始记录及隔离 owner generation 均进入绑定，实际输入清单字节在加载和结束时复核。

原生写入之后若日志或 owner 更新失败，pending transition 不会被 generation=0 掩盖；结果记录可观察字节及 unknown 状态。正常已确认 stage 会在 finally 中恢复，无法确认的 native 结果、崩溃或超时不伪报恢复。此边界是 host 协调、串行隔离内存，不是生产 owner、原子提交或崩溃恢复。

## 执行前必须具备

尚须新面板完整终态与独立准入、完整输入 SHA、实际 transport 终态和 source/input freeze。执行来源必须如实为 LOCAL 或 ROG，并维持一 CPU、512 MiB、120 秒科学上限及 180 秒外部上限；最终32 MiB输出限制需核实际ZIP。此次源码审阅不单独授权科学消费；后续只允许一项明确冻结身份的组合资格。

该数值包络仅覆盖保存特征上的读出，不覆盖全部 HCSN 状态生成误差，也不提供总体统计或交易收益保证。逐文件来源见配套JSON。
