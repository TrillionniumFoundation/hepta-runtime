# HIA F32 字段条件 stage/restore：230 次原生资格通过

本组件在**隔离的真实可写内存分配**上读取当前字段，核对全部期望原字、固定长度和有限性，全部预检通过后复制desired字段；restore再次核对当前字段并复制保留的parent原字节。固定ROG v8直接后端资格已通过 **230次native调用、41次Core VM对照**。两种真实parent与旧已拒绝字段都在同一个分配上完成stage、拒绝过期期望和原字节恢复。

它不是模型质量门、生产采用、原子CAS或崩溃恢复事务。目标在预检与写入期间必须由调用者串行独占。写循环中断可能留下部分字节；owner、版本锁、持久journal与崩溃恢复仍未完成。原installed HIA v9 source UNKNOWN保持原状。

## 1. 实际运行证据

| 项目 | 记录 |
|---|---|
| durable job | 1a2cbe3266e-13a23-4032，succeeded，exit 0 |
| run_id | field96-conditional-native-bd7197-20261231-r1 |
| stable key | wsp-bd7197-field96-conditional-native-v1-r1 |
| Source freeze SHA256 | 4433769c4859915992bfba3438db51f7c6ee35d3434dfcd872e283fb23ac695a |
| RESULT SHA256 | f9d8cf7792fc79cd52e766caae22ea30b9011b9b6aac72f793cfe66010c3f885 |
| native尝试/完成 | 230 / 230 |
| Core VM对照 | 41 / 41 |
| 实际进入Core | 227次；另3次在ABI拒绝 |
| 完整程序耗时 | 2.817384863010375秒，含源检查、构建与有限资格 |
| 主进程最大RSS | 32,202,752字节 |
| 资源 | 1个CPU affinity，CPUQuota25%，512MiB MemoryMax/AS，nice19 |
| 新模型工作 | 0新候选、0前向、0训练、0新seed、0生产采用 |

原始报告为native_r1/RESULT.json，逐例原始结果在native_r1/cases/的12批文件。BUILD.json中的native_execution_qualified=false描述构建阶段；后续实际执行证据由RESULT.json提供。EXECUTION_RECEIPT.public.json是显式白名单投影，没有私有launch nonce或嵌套服务raw text。

## 2. 能力与接口

固定commit f33d8da316de8fdf27b504371f1a5310997ff548；ROG既有工具链为 /home/qian-qi/chain-v48-849732-hepta-f33d8da-r1。该版本可写类型名为mutbuf，不存在writebuf类型。hia_opcodes.py把view定义为readbuf或mutbuf，buffer.load允许两者，buffer.store只允许mutbuf。

本次“读取mutbuf”正探针实际通过Core准入；“写readbuf”负探针被E_HIA_TYPE拒绝。实际内核读取同一个target的current字节，未将readbuf快照到独立输出的materialization冒称读取目标内存。

入口：

    field96_replace(expected: readbuf, desired: readbuf, target: mutbuf) -> u32

每个buffer均为384字节，即row-major little-endian 2×48 F32原字。外部ABI将每个buffer展开成(pointer,uint64 length)，返回u64高32位为ABI状态、低32位为Core状态。

调用者必须提供真实有效、大小正确、存活的分配；目标与readonly输入不重叠，target在整个同步调用期间串行独占，readonly输入不能同时被其他线程改变。wrapper会拒绝数值extent、地址溢出和可写区间重叠，但不能认证任意指针来源与存活性。资格中的正常调用使用真实独立分配及各16字节前后canary。

## 3. 全预检后写入，恢复原字节

三个长度先检查；随后96字完整扫描并累计状态位。每字通过四个u8 load组合为u32，finite谓词为exponent!=255，不要求F32算术。比较的是原始位模式，+0与−0不混同。

唯一store位于flags=0后的write_byte block。预检offset为0,4,…,380，最后一次load最大索引383；复制循环写byte0…383。在长度或预检flags拒绝分支，没有store。这个源级不变量及有限native/canary测试，不被扩写为任意HIA程序或任意无效指针的普遍安全证明。

| Core状态 | 实际次数 | 含义 |
|---:|---:|---|
| 0 | 8 | 完成复制，含真实stage/restore、no-op及有限边界fixture |
| 1 | 9 | 至少一个长度不等于384 |
| 2 | 101 | expected与target原字不匹配 |
| 4 | 102 | desired含Inf/NaN |
| 8 | 6 | current含Inf/NaN |
| 14 | 1 | mismatch、desired非有限、current非有限同时出现 |

另有两次ABI_ALIAS=4、一次ABI_EXTENT=1，均未进入Core。所有拒绝都保留target、canary及readonly源的原字节。current有限性是额外保守门，因此本组件不会尝试抢救已非有限或半写损坏的current；这种恢复仍属于另一个owner合同。

restore不计算负delta。将expected设为实际已stage字段、desired设为原parent字节，并对同一个target再调用本入口。两种真实字段恢复后的完整SHA分别为：

- HCSN：e003236f2fa032efb1db42c48a240243e7f4369ff77161ad1554c90fae6f87f5
- EWMA：34ab9a89305be149b0f6ef73bc2b65a68261d66ffa68f72c11f96aa89fb22e6c

正向stage使用旧已拒绝mixed-sign字段，仅验证字节操作。该字段可被复制不意味着它通过质量评价；原任务失败没有被撤销。

## 4. 直接原生构建

HIA assembly→完整Core验证→直接x86-64 machine emitter→ELF object→外部linker。构建报告明确c_codegen_used=false、llvm_codegen_used=false、fallback_used=false，gcc仅链接生成的object。

| 产物 | SHA256 |
|---|---|
| field96_stage_restore_v8.hepta | 2df1554529f9a2bb3f26fcf4a4f5e3b8be8995e7396fa70e54963cd9aa02493d |
| Core | 59cf2bdb76c058e5812afa5239537990d3d697a3ddb86879a4ac3be38efd78bb |
| object | 57f3b133d8c36ae8434e762ff61defece7e05dfbca7cd1b077bc383ab306998a |
| 共享库，19,240字节 | 1cc734a850c3158747474e78d324dab0c30b560183fce7e339951fbaafccc24d |

Python只提供fixture、真实分配、独立oracle和证据记录。native收到原始bytes与长度，全部current比较、finite判断及复制都由HIA内核执行。Core VM是额外对照，不是native计算fallback。

## 5. 控制与复核

PROTOCOL_ZH.md与源码先冻结后执行，SOURCE_FREEZE.json中的NOT_EXECUTED是冻结时的历史状态；实际终态以RESULT为准。控制覆盖全部96个位置的current低位不匹配、全部96个位置的desired qNaN、正负Inf/sNaN/qNaN、三个参数各0/383/385长度、signed-zero、subnormal、normal边界与有限最大值。386字节和可写区间别名在ABI拒绝。

41例Core VM包括真实正逆恢复、全部长度/特殊值类及首中末位置对照，其余native拒绝也逐项对照独立byte oracle。所有attempt在调用前落盘，失败会保留原始日志、已有批次和异常；本次没有重跑或替代失败作业。

SOURCE_FREEZE、输入NPZ/数组SHA、Core/object/shared bytes和原始结果全部保留。原输入仅是旧四数组；没有使用新family候选或读取新seed面板。整个操作不检查中心化、354约束、RMS预算、NDU或held-out质量，不能代替这些独立资格。

在固定工具链下重新复核时必须使用新的真实操作身份和不存在的输出目录：

    /usr/bin/python3 -B /absolute/source/qualify_native.py --toolchain /absolute/clean/hepta-f33d8da-checkout --source-freeze-sha256 4433769c4859915992bfba3438db51f7c6ee35d3434dfcd872e283fb23ac695a --run-id NEW_INDEPENDENT_RUN_ID --output-directory NEW_OUTPUT_DIRECTORY

源码不会清理或改变已有HIA选择器，发现选择器即拒绝。不要覆盖native_r1，也不要把新离线资格补写到旧installed UNKNOWN身份。

## 6. 独立只读互审

independent_review/INDEPENDENT_FIELD96_REVIEW.json是另一代理对冻结源码、原输入NPZ字节、Core/object/shared产物、12批230条原始记录和41条VM对照的独立只读复核。其SHA256为05e8df553dfa89340fb6c6f99b04dcaac41903f5cd46e06fb6b9969502953990。复核确认219次Core拒绝与3次ABI拒绝均不改变目标分配，两次真实同目标正逆恢复成立；本次互审新增native、VM、模型调用均为0。复核不扩大有限测试与调用者合同的适用范围。中文复核与显式白名单收据原字节一并收录。

## 7. 尚未闭合的集成工作

此组件可作为Agent提交前的隔离字段操作原语。完整WSP仍需owner世代与互斥、模型内部机制定位、语义与范围检查、独立质量验证、生产提交、持久journal和失败恢复策略。预检拒绝无写与中途故障可能部分写必须分开。此处没有原子提交、并发CAS、崩溃恢复、模型生产采用或完整WSP目标闭合的声明。
