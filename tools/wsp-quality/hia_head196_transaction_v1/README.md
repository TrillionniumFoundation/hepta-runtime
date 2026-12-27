# HIA 原生 F64 head196 联合参数事务

该组件已经在隔离内存中，用真实 HIA 生成的机器码完成固定 joint-QP 候选的正写与逆写：**196 个目标 F64 词全部核对，其中 164 个实际改变；完整 2,208 字节候选工件匹配，随后同一内存分配恢复完整父工件。** 没有改变九臂留出使用的 checkpoint。

## 新布局与真实 checkpoint 绑定

这是独立的 `hepta.wsp.actual-head196-view.v1` safetensors 投影。它使用新的 tensor 名称 `head196`、shape `[196]`、dtype `F64`，不是旧 head147 工件。

| 词位置 | 原 checkpoint 字段 | 词数 |
| --- | --- | ---: |
| 0–143 | `network.w2[0..2][0..47]`，按行展开 | 144 |
| 144–146 | `network.b2[0..2]` | 3 |
| 147–194 | `network.w2[3][0..47]` | 48 |
| 195 | `network.b2[3]` | 1 |

前三个 Q 输出占前 147 词，Belief 输出占后 49 词。总计改变 147 个 Q 词和 17 个 Belief 词，剩余 32 词保持。640 字节公共头之后是 1,568 字节 little-endian binary64 payload，总长 2,208 字节。共同头绑定父/候选 gzip SHA 和包含每个真实词身份的私有坐标清单 SHA。

投影工具检查父与候选外层 gzip 摘要，解码后检查完整候选 canonical JSON 摘要。它将 typed payload 重新写回父的完整数据结构，并核对整个 canonical JSON 与实际候选完全相等；所有非 `w2`/`b2` 字段保持。该操作是投影和复核，不是新权重求解。容器头构造、gzip/JSON 解析和摘要属于宿主工作。

| 对象 | SHA-256 |
| --- | --- |
| 父 gzip | `da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d` |
| 固定 joint-QP gzip | `73e26f82a2739699d8bd87c51cf694fe56d3e5c55ed19c606454c73cd7b916c1` |
| 候选 canonical JSON | `1cee2b49a2ab31059773d6657dfb4513fb0efda4b8016b423032a63487ac9cc6` |
| 新父 typed 工件 | `00ffd72514932ca02b96c48659daffc8b7928cf3838e4f53b958309a1cd86901` |
| 新候选 typed 工件 | `1f8aac0c95384273fdfabbfbdd1c0e0cb6351c1b6d7f46bdb93ed877cb2b69f5` |

实际参数差的精确平方范数仍为
`757722267158085836206920735548594113 / 1329227995784915872903807060280344576 < 1`。

## 真实原生入口

新的导出符号是 `wsp_f64_196_transaction`，使用既有 HIA direct borrowed-byte ABI。参数依次为 mutable artifact 指针和长度、readonly expected 指针和长度、readonly replacement 指针和长度。要求三个长度精确为 `[2208,1568,1568]`。返回 u64 的高 32 位是 ABI 状态，低 32 位是 Core 状态。

| Core 状态 | 含义 |
| --- | --- |
| 0 | 完成 payload 写入 |
| 1 | 精确长度不符 |
| 2 | expected-old 与实际 payload 不符 |
| 3 | expected 或 replacement 含非有限 F64 |

第一遍只检查：逐字节比对全部 expected-old，并在每个 8 字节边界用指数位拒绝 NaN 和 infinity。第一遍完全通过后，第二遍才执行唯一的 `buffer.store`。写入范围限于 artifact `[640,2208)`。逆写使用相同函数，交换 expected 与 replacement。

Core 源有 11 个块、58 个操作。验证与写入的循环索引上界均为 1,568；有限检查最多读取 payload 字节 1,567，写入最多到 artifact 字节 2,207。验证阶段没有 store，因此正常返回的长度、mismatch 或非有限拒绝不会留下部分写入。写入阶段受到中断的情形仍需宿主持久事务层处理。

编译使用 Hepta `321daf28ef230a532f0f382469a9f6fc4f4fa249` 的 21 个固定源码文件和现有 standalone emitter。没有 C/Rust/LLVM 参数写入实现，没有 Python 写入 fallback，没有修改运行服务或注册 MCP schema。Agent scalar emit 未开放 borrowed export，所以这里使用同一实现的既有 standalone API。

| 原生身份 | SHA-256 |
| --- | --- |
| 输入 Core JSON | `ae765359d02706256d7cb4615f0d3f7d4d27a3ebe89bd2feff51ac2d622e1b47` |
| verifier canonical Core | `d15b2457f8c4f3c4f44d182ed93e1333d43bd27133482a1fa50003d389b0b200` |
| 目标 object | `369aa0a3e1b0662934acde06d3dc343bccd04c194019d1030213be14e3bc5d17` |
| 最终 shared ELF | `32e0facb37a3ac76e8da2c5c09e98cdf618d2a78a6e378419c9c4aec4eba0dfd` |

输入 JSON 和 canonical Core 的摘要分别保存。ELF 为 17,760 字节，生成机器文本 4,917 字节。loader 核对完整 ELF 摘要，将其写入内核确认四项 seal 的 memfd 后加载。

## 已执行的 708 次原生资格

| 场景 | 实际 native calls |
| --- | ---: |
| 实际 joint-QP 正写与同一分配上的完整逆写 | 2 |
| 每个 196 坐标的 expected mismatch | 196 |
| 每个 196 坐标的 replacement NaN | 196 |
| 每个 196 坐标的 matching current/expected NaN | 196 |
| 首尾、Q bias、Q/Belief 边界的 ±0、±subnormal、最大有限值正写/逆写 | 84 |
| 有符号 infinity 和 signalling NaN | 12 |
| 长度失败，含旧 head147 长度 | 13 |
| null、地址 wrap 和 mutable alias | 8 |
| 合法 readonly alias | 1 |
| 合计 | 708 |

87 次成功全部得到所需完整字节；621 次拒绝全部保持 artifact 原样。所有调用中，两份只读输入保持不变，**三个实际分配的参数范围两侧各 32 字节、合计六处 canary 均保持**。有限数值正逆写涵盖坐标 0、143、144、146、147、194、195。该边界检查补足了旧 head147 资格未包含借用范围外邻接 canary 的范围。

资格循环及结果保存测得 CPU 0.061625564 秒、wall 0.061631419 秒；该数值只覆盖小型机械资格，不包含历史求解、完整 Actor、统计或完整进程启动成本，也不用于与训练的计算量比较。私有观察保留 708 次调用的六个真实 ABI 参数字、返回值、输入输出摘要和每处保护检查。

## 复现与范围

```bash
python3 prepare_fixtures.py --parent "$PARENT_GZIP" --candidate "$JOINT_QP_GZIP" --out "$NEW_FIXTURES"
python3 build.py --compiler-root "$PINNED_COMPILER" --output-dir "$NEW_NATIVE_BUILD" --linker ld
python3 qualify_head196.py --native "$NEW_NATIVE_BUILD/PARAMETER_TRANSACTION.so" \
  --sha256 32e0facb37a3ac76e8da2c5c09e98cdf618d2a78a6e378419c9c4aec4eba0dfd \
  --fixtures "$NEW_FIXTURES" --output-dir "$NEW_QUALIFICATION"
```

本组件的 HIA 函数不解析 safetensors 头，也不判断统计证据或部署资格。调用方负责活跃且大小正确的分配、exclusive mutable range、无并发修改和经摘要验证的 typed artifact。观测 canary 与有限测试不构成完整 ISA 或所有输入的机器证明；当前独立 Safe Core profile 不覆盖本核的循环与三借用区间。

持久发布、flock、journal、snapshot、fsync 和崩溃恢复继续属于已独立验证的宿主层。本组件没有把旧 head147 宿主循环自动宣称为 head196 集成资格，也没有生产写入、训练、完整 Actor 重跑或新留出读取。
