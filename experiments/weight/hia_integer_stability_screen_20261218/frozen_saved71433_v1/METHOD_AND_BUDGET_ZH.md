# 同一 Gamma34 ELF 的两份完整保存掩码资格

## 冻结目标

本实例复用阶段 1 已通过 82 次控制的同一 71,848 字节 ELF，SHA-256 为 `160a8d6f14451966c6c6b0287b031ef577382dfded445762cce758fbbdd184a9`。不重新汇编、发射、链接或运行边界夹具。

输入固定为原 matched161 的 BP4 分数、合法动作掩码、完整 BP4 checkpoint，以及已冻结 direct 和 autograd2048 的完整 checkpoint。对每个候选的全部 71,433 行使用整数 HIA kernel 求稳定标志，与原精确 host 筛查已保存的 uint8 掩码逐字比较。也逐字核对 kernel 返回的旧 BP4 动作。direct 原 planning gate 仍为 false；本实例不改变候选及其模型质量资格。

固定调用次序为 direct 后 autograd2048。每臂 17 个 4,096 行批次与一个 1,801 行尾批，总计 36 个导出函数调用、142,866 行。参数形成和读入均是已有 F32/F64 原始整数位，不调用浮点点积、Python Fraction 筛查、host argmax、Actor、优化器或价值 DP。

## 数学与来源复用

令 G = 2^53 − 100。每个可编辑动作的 E = D·G + 100·S，D 为旧/新 F32 参数的精确 L1 差，S 为两份参数的 L1 范数之和。F32 单位为 2^-149，F64 单位为 2^-1074，所以成对 E 左移 925 位后与保存分数间隔乘 G 比较。早索引竞争者用严格大于，晚索引用大于等于；正负零相等。未改变但非零的 Q 行仍保留旧/新两份点积误差项。

上述整数谓词、34 × 64 位中间量界、全批输入预检和输出边界已由原阶段 1 冻结与资格证明。本阶段原封不动使用其 ELF。模型侧所需 H、点积误差和终端来源依据先前已完成的全 71,433 行 native head 资格、原完整 scientific manifest 及固定候选 Actor 来源证据复用，不重算这些证明。

读取链先验证阶段 1 结果与监督回执、旧 head 资格的 result/protocol/input manifest/world results、原 exact screen 的 result/output manifest/input bindings、原完整 master 与世界顺序，然后读取各世界已保留的 old_argmax 原始 wire 及 expected action。q 原始 SHA、mask 全局 SHA 和 BP4 action 全局 SHA 均重新对账。完整候选 checkpoint 必须与原 BP4 的 w1/b1、Belief 的 w2 第四行及 b2 第四词逐 F32 word 相同。H 本身不进入本 kernel，因此本阶段 H 读取和数值验证计数均为零。

## 执行前冻结

所有 36 份 native wire 在 CDLL 之前形成不可变 bytes；每份的长度、SHA、行偏移与 checkpoint 来源写入 INPUTS_FROZEN。为避免重复保存 8 MB 相同分数，持久证据先写一次 4,000,248 字节的完整保存行、完整三份 checkpoint、原索引、原 BP4 actions 及两份参考 stable mask。加上冻结 source 和逐批 recipe，可逐字重建每份 wire。报告明确区分“全部 wire 已在内存形成”与“全部精确组成件已持久化”，不声称存在 36 份独立 wire 文件。

每次调用前记录 attempted 计数和输入 SHA。调用返回后保存完整 native 输出及 scratch，并检查输入未改、两端 canary、成功状态、scratch 清零和两类逐字相等。首次失败停止，保存已完成调用；超时、信号和未知启动均不产生新 key 或自动重跑。

## 资源和唯一身份

目标为 desktop 原保存缓存。Python `/usr/bin/python3.12` 与 libc 已通过只读 full SHA 重新核对，实际运行还会再次验证。仅使用标准库、已保存数据和同一 ELF。

worker 单核 CPU0，hard CPU 60 秒、AS 512 MiB、单文件 16 MiB；supervisor 同核，继承 hard CPU 70 秒以允许 child 设置 60 秒，安装和监督全程另有 10 秒 CPU profiling timer，并仅在 Popen 后把自己的 hard CPU 降至 10 秒。实际完整 CPU 成本分别记录 parent 与已收 child，不能重复累计 child 内部报告。supervisor 总墙钟 90 秒含 source 拷贝；超时 SIGKILL 后最多 5 秒收取。部署与监督同一父进程还受 105 秒总 alarm，child 配置 PDEATHSIG 与父身份 race check。开始前须有 64 MiB 空闲空间。

阶段 1 实测最重的 4,096 行、每行 5 个比较批次约 0.412 秒，142,866 行同比外推约 14.4 秒仅供预算依据；这不是本阶段实测时间。60 CPU / 90 wall 的冻结上限保持，不因慢于预估或失败而增加。

来源 ZIP、payload 目录、run 目录和全部证据文件使用 exclusive create。h PTY 只使用一个冻结 idempotency key；未知启动只能按原身份对账。最多一次本阶段执行，没有编译或边界重测。

## 结论范围

通过只能说明：同一原生 HIA 整数谓词在固定两臂完整保存域上，得到与原 exact 筛查逐字一致的稳定掩码，并给出相同 BP4 父策略动作。它不新增原 Actor、候选 head 前向、训练、独立测试世界或端到端模型质量证据；也未把这份研究 ELF 接入 production v9 或修改线上 incumbent。

阶段 1 的一份汇编/发射/链接和 82 次控制永久保留。本阶段最多追加 36 次 native screen。若全部通过，全任务累计为一次编译和 118 次 native screen 导出调用，不能把本阶段零编译写成全任务零编译。
