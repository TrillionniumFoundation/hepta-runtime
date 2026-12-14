# HIA Q32 路径数值核：事前合同 v1

本目录新增一个独立的 HIA 数值核，计算冻结的有限路径递推。源文件与资格预算必须先封存；本版源码准备时 **0 编译、0 原生调用、0 参考案例执行、0 模型、0 求解器**。没有改动 Rust、模型权重或生产入口。后续实际状态以对应的 `BUILD_BINDING.json`、一次资格 `RESULT.json` 或保留的失败回执为准。

## 对应公式与边界

令 `S = 2^32`，所有效用、即时值和边界以 signed i64 原始词表示；折扣词 `g` 属于 `[0,S]`。对 1..512 个事件：

\[
u_n=t,\quad c_k=\operatorname{roundEven}(g_k u_{k+1}/S),\quad
u_k=\min(H,\max(L,i_k+c_k)).
\]

加法中的和是数学整数和，溢出时按真实方向夹取。输出同时给出每一步的原始词，以及数学和被夹取的事件数。要求 `L < H`，终值及每个即时值均在 `[L,H]`，与已审阅的 Rust 路径数值前提一致。中间乘积没有单独夹取。

这是当前 Rust Q32 路径数值公式的独立 HIA 实现。它不接收也不认证 NDU 目标、事件摘要、规范序列、行动或 law；外层必须固定这些身份并承担策略/图评估。这里没有把加性期望、一般 NDU、FBSDE 或全局策略优化合并为同一个结论。

对应依据：

- `hepta-private-ci@fcc0dc0884ac35ffb1685f84a2d038536606ffb8` 的 `codex-rs/hepta-ndu/src/recursive.rs`（SHA256 `8f5b71cbbc217d4b07a0d4797944eedf5d3c3bd3884cd6fbcb304a48318102fb`）和 `fixed.rs`（`f400db811f757422339f5800de2451a7250bc582726c70c617138461ea52ead2`）。
- 已发布 `reference/ndu_global_acceptance_20261214/NDU_GLOBAL_ACCEPTANCE.zh-CN.md`，runtime commit `3802d94f5d9b4e794eb905f15c7b622d778ae962`。
- 复用的 WSP18 load/put 与 author_support、WSP28 signed comparison 的完整 SHA 见 `contract.py`。编译器仅允许 `4eb5d1242f49745f5bceb2134e2db5f189952478`。

## ABI

所有字段为 little endian；signed 字段采用二补码。

| 输入偏移 | 类型 | 含义 |
|---|---|---|
| 0 | u64 | `NDQ32V1\0` 的 8 字节 magic |
| 8 | u64 | n，1..512 |
| 16 | i64 | terminal |
| 24 | i64 | lower |
| 32 | i64 | upper |
| 40 | u64 | 保留词，必须为 0 |
| 48+16k | i64 | instant[k] |
| 56+16k | u64 | discount_raw[k]，0..2^32 |

输入长度严格为 `48+16*n`，最大 8240 字节。输出长度严格为 `24+8*n`，最大 4120 字节；依次为 u64 n、u64 projection_count，以及 n+1 个 i64 值 `u[0]..u[n]`。成功返回实际输出长度；固定错误码见 `contract.py`。FFI 外层最大 buffer extent 为 8240，extent 错误为 `1<<32`，重叠 buffer 错误为 `4<<32`。

内核先检查输出长度的范围，然后检查完整输入（包括最后一个事件），再检查对应 n 的精确输出长度，之后才开始写输出。非法输入保持输出的所有分配字节不变；只读输入也不变。主张的是验证错误路径不写输出，不包含外部中断或任意内存故障下的崩溃原子性。资格中的 alias 指针始终处于真实分配的 buffer 内；没有构造任意地址调用。

## 源码与独立参考

`q32_path.pseudo` 使用 unsigned u64 的高低 32 位乘法分解和符号判定。`reference.py` 使用标准库 Fraction、向下取整和精确余数实现 ties-even；它不复用 limb 算法、unsigned wrap 或 native 结果。

`MATH_NOTES.md` 证明中间值的界、signed sum 的正确夹取与误差递推。对**同一组存储输入、同一夹取边界**的未量化实数递推，所有位置误差分别不超过 `(n-k)*2^-33` 个物理效用单位；512 步时不超过 `2^-24`。该界不覆盖输入量化误差、未夹取财富、模型预测误差、law 错设或一般 NDU 离散化误差。

## 事前资格与预算

固定 62 个正常数值案例：28 个手工边界、32 个 seed `20261214` 的标准库随机小路径、2 个 512 步路径。覆盖 ±ties、half 两侧、gamma 0/1/接近 1、i64 两极、正负数学加法溢出、有限上下界夹取，以及 projection_count。

另外固定 22 个 native 非法输入/extent 案例、2 个真实分配内的重叠 ABI 案例、8 个先于加载 native image 的 host 拒绝案例。最大 **86 个 native call intents + 8 个 host 拒绝**。种子生成器属于冻结源的一部分，实际 Python 版本与全部 input/output bytes 将写入结果，不能把不同环境产生的案例集默认为逐字相同。

每个正常案例逐字匹配 Fraction 输出并检查每个位置的实数递推误差界。每个非法 native 案例校验事先指定的错误码和完整输出 sentinel 不变；alias 检查完整共享分配不变。案例、输入词、输出词、hash、调用 intent/return 日志和失败回执全部保留，不跑旧 WSP 资格、旧 NDU 两反例或任何模型。

编译最多一次 shared image emission，0 object emission、0 kernel 调用，1 CPU、1 GiB 地址空间、120 秒 CPU 限制及 120 秒协作式结果截止。资格最多一次，1 CPU、256 MiB、30 秒 CPU 限制及 30 秒协作式结果截止。外层 operator 必须另外规定 wall timeout；协作式截止不会中断卡死中的 ctypes 调用，不能称为硬 wall kill。

## 执行顺序

1. `freeze_protocol.py` 只解析源码 AST、核对共享依赖并生成 create-only `SOURCE_PROTOCOL.json`；不生成案例或调用编译器/native/reference。
2. Root 审阅并发布 source/protocol 后，按固定身份执行一次 `build.py`。它核对编译器 commit 与相关路径无修改；沿 WSP18 生成 HIA，验证导入和 namespace 逆变换 AST，并生成一个共享库。
3. Build 将生成源码、共享库和 build 回执的 SHA 写入 create-only `BUILD_BINDING.json`。Root 先独立读取并绑定该文件的 SHA，才开始资格。
4. `qualify.py` 必须同时给出 source protocol 与 build binding 的 SHA；重新核对后才加载 image。fresh 结果目录是唯一 attempt，已存在目录拒绝；无自动重试。
5. 每次 native 调用前持久追加并 fsync intent，返回后追加记录。失败回执区分 intent 上界、wrapper attempted 计数与已正常返回计数；SIGKILL/掉线时以现有 intent 日志保守计数。身份不明时只查询原任务，不提交新任务。

示例命令中的完整 SHA 由冻结与 build 产物提供；本 README 不授权运行：

```sh
python3 freeze_protocol.py
python3 build.py /path/to/pinned/compiler --out /fresh/build \
  --source-protocol SOURCE_PROTOCOL.json --protocol-sha256 SOURCE_SHA256
python3 qualify.py /fresh/build --out /fresh/qualification \
  --source-protocol SOURCE_PROTOCOL.json --protocol-sha256 SOURCE_SHA256 \
  --build-binding /fresh/build/BUILD_BINDING.json --binding-sha256 BUILD_BINDING_SHA256
```

实际资格通过只会支持该 image、该 ABI 与该固定合成集上的数值一致性。全输入正确性依赖给出的算术证明与编译器语义前提，不能由 86 个调用宣称全面穷举。该目录不证明任何检查点收益提升，也不完成 NDU 全局权重编辑验收系统。
