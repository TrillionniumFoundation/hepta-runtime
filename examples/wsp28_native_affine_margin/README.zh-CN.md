# WSP28：原生有界区间 affine-margin 验证器

WSP28 把单行 \(b-A\delta\) 的保守区间计算和 margin 判定放进实际执行的 HIA 整数内核。最多 147 项，A 与实际参数增量的端点使用 Q29，b 和 margin 使用 Q58。内核先检查整个输入，再计算每项四个端点乘积的极值，最后写出区间和判定。

**内核已通过首次冻结资格；真实 WSP26 checkpoint 的首次 ROG 集成在固定动作/特征身份门被拒绝，尚未进入 1,500 行原生验收。** 原失败与冻结协议保留。来源绑定、Fraction 向外编码、完整模型前向及已知 law 价值仍由宿主负责。这里是 primal margin 验证组件，不是新的候选优化器或完整 HIA 模型。

## 已执行证据

| 检查 | 首次结果 |
| --- | ---: |
| 合法原生区间行 | 61 |
| 与 Fraction 结果不一致 | 0 |
| 全局端点枚举对照 | 90 |
| 原生无效输入/ABI 拒绝 | 35 |
| 宿主类型或范围拒绝 | 7 |
| 错误接受 | 0 |
| 额外保守拒绝 | 12 |
| 本轮真实 checkpoint 读取、前向、LP | 均为 0 |

[qualification.json](evidence/qualification.json) 记录逐案例结果。合法行覆盖零项、正负乘积、跨零、最大 147 项、最大正负累加、抵消及非二进制有理数。35 个原生拒绝包含 30 个 Core 错误、2 个 wrapper extent 错误及 3 个有效分配内的输入/输出重叠；拒绝均检查输入和输出字节未变。

保守拒绝是有效行正常返回区间且 accepted=0；native refusal 则是格式、域或 ABI 错误并保留输出原字节。两者分开统计。

固定 [Hepta compiler 4eb5d124](https://github.com/TrillionniumFoundation/Hepta/tree/4eb5d1242f49745f5bceb2134e2db5f189952478) 直接发射 x86-64 机器码，由系统 linker 链接；数学内核不使用 C/Rust/LLVM 生成或 Python 数值回退。HIA 共 7 函数、217 个 Core 操作，只复用既有 word load/put，没有导入软件浮点求解。

| 身份 | SHA256 |
| --- | --- |
| HIA 源 | 36dae2efef70b4668ffc7b446314569c770b6b8b9ee2531d411656562f1d50b2 |
| 合格 native image | dbc512b30fcf613f40ee332bb1f45503f3ed3ffef5c9342ecf3c86aab98649a2 |
| build receipt | 0a1e074d4093fa82977e0c353933e8b51e6f05203a439a3561afbd4816379252 |
| kernel 协议 | fdfc59856750d36fbb13af423018bafb2767fcdba9304bfc6b1070fb1cab701d |
| 首次资格 | f8b18c0a9e9047fb4a4e710cf2b55902baa6fe95ec9d31cba51de150147b660d |

[build.json](evidence/build.json) 保留构建当时的 emitted-not-executed 状态，真实执行资格另存，不覆盖历史回执。

## 数学域

令 \(P=2^{29}\)、\(S=P^2=2^{58}\)，端点采用 signed two's-complement 64-bit word。

| 量 | 实数范围 | 整数范围 |
| --- | --- | --- |
| A 端点 | \([-1,1]\) | \([-2^{29},2^{29}]\) |
| delta 端点 | \([-1/16,1/16]\) | \([-2^{25},2^{25}]\) |
| b 端点、margin | \([-16,16]\) | \([-2^{62},2^{62}]\) |
| 返回端点 | \([-403/16,403/16]\) | \([-403\cdot2^{54},403\cdot2^{54}]\) |
| 项数 | 0 至 147 | 先检查再计算 extent |

内核计算 \(L=b_{\rm lo}-\sum_i\max(\text{四角乘积})\)、\(U=b_{\rm hi}-\sum_i\min(\text{四角乘积})\)，全部乘积直接是 Q58。判定用 signed 比较 \(L\ge\lceil mS\rceil\)，不计算可能溢出的 \(L-m\)。

精确点经最小 floor/ceil 外包时，完整返回区间的宽度至多

\[
147(1+1/16)2^{-29}+2^{-58}\approx2.90922\times10^{-7}.
\]

更宽区间仍有可靠包含，但不承诺这个细宽界。原参数盒 \(R_0=1/16-2^{-32}\)、Frobenius 预算和支持许可由宿主另行精确检查。数学推导见 [MATH_NOTES.md](MATH_NOTES.md)。

## ABI、失败路径和工程记录

header 48 字节，每项 32 字节，最大合法输入 **4,752 字节**，输出固定 24 字节。

| 偏移 | 字段 |
| --- | --- |
| 0 / 8 | u64 magic W28AFN1 加零字节 / u64 n |
| 16 / 24 | i64 b 下/上端点，Q58 |
| 32 / 40 | i64 向上编码 margin，Q58 / u64 reserved=0 |
| 48+32i | i64 A 下、A 上、delta 下、delta 上，各 8 字节 |
| output 0 / 8 / 16 | i64 L、i64 U、u64 accepted |

Core 先检查 output extent、完整输入 extent、magic、计数、reserved、全部域和区间次序，再累加和写出。borrowed-byte wrapper 另检查 extent 和可变范围重叠。宿主仍须提供存活、正确大小的分配，并保证调用期间没有并发改写；数值地址检查不能认证任意 pointer。

首次冻结前的独立审阅发现原 pattern 的 wrapper extent 4,096 小于 4,752，已在任何 native 资格调用前改成绑定 MAX_INPUT_BYTES，并发射新 target。未合格 v1 构建及修正保存在 [ENGINEERING_ATTEMPTS.json](evidence/ENGINEERING_ATTEMPTS.json) 和 [UNQUALIFIED_BUILD_V1.json](evidence/UNQUALIFIED_BUILD_V1.json)。实际资格使用 v2，147 项边界已经执行。

[独立只读审阅](evidence/INDEPENDENT_REVIEW.md) 核对最终源码、数学、wrapper、compiler 和资格身份，没有重复 native 或模型实验。[WORKSPACE_PRESERVATION.json](evidence/WORKSPACE_PRESERVATION.json) 记录在 /tmp 视图重置后，从固定 commit 恢复并逐文件校验保存的 compiler 与 native target；没有假装丢失的原目录仍然可用。

## 真实 checkpoint 联通的冻结范围

[run_checkpoint.py](run_checkpoint.py) 只复核 WSP26 原候选，不求解 LP、不生成参数、不编辑 checkpoint。集成协议 SHA256 为：

21035769491d0ef7ad8c9710abd98f1056c4a6c2f0c8752ab0af5dde66ecd80f

[INTEGRATION_PROTOCOL_FROZEN.json](INTEGRATION_PROTOCOL_FROZEN.json) 绑定 WSP26 原 A、b exact、行元数据、oldguard 动作、H 和两种 graph 身份：1,500 个 editable 比较，每行保留全部 147 项；1,284 个固定终止比较仍在宿主检查。候选 canonical SHA 为 3245dc1fd3de2606c222fdbb812d67409fcf8d368ce7f81dfe5a9bbb6664ab15。

宿主以两个实际存储词各自的 Fraction 之差构造 delta，以 exact_rhs(term,theta,0) 构造 b。不能用先浮点相减的增量或 nearest binary64 LP RHS 替代。每行向外编码后送入已冻结 native image；独立 Fraction oracle 检查返回区间、点包含和细宽界，聚合原生门与精确点 margin 判定。任一域拒绝、native 拒绝、oracle 差异或门失败都会保留，不能修复输入后重试。

随后原完整 NumpyPolicy 再执行 old1004，核对实际动作、实际 margin、固定终止分数以及两种已知 law 的全状态价值身份。输入母本和候选字节最后复核未改。**这将证明原生行验证与已有候选的联通，不新增泛化、未知 law、市场收益或全局最优证明。** 冻结时尚无真实集成结果，不预设 1,500 行都会通过。

公开输出只有身份、哈希、计数、聚合区间和原完整验证摘要。逐行数值 margin 也不公开，以免多个线性观测反推出参数。权重、A、delta、完整数值行和 checkpoint 不进入公开输出；完整派生 fit53 checkpoint 经授权私有输入挂载提供，明确记录这一输入事实。

## 源文件和重放

| 文件 | 职责 |
| --- | --- |
| [contract.py](contract.py) / [affine_margin.pseudo](affine_margin.pseudo) | 有限域和 HIA 编写源 |
| [affine_margin.hepta](affine_margin.hepta) / [build.py](build.py) | 实际 Core 程序与固定 compiler 构建 |
| [api.py](api.py) / [reference.py](reference.py) | Fraction 外包、分离 buffer 调用和独立 oracle |
| [qualify.py](qualify.py) / [freeze_protocol.py](freeze_protocol.py) | 首次冻结工程资格 |
| [run_checkpoint.py](run_checkpoint.py) / [freeze_integration.py](freeze_integration.py) | 单独冻结的真实候选联通 |
| [vendor](vendor) / [fetch_source_bundle.py](fetch_source_bundle.py) | 字节未改的 WSP26 helper 与固定源获取 |
| [MANIFEST.json](MANIFEST.json) | 本目录公开交付的逐文件身份 |

编译器参数必须指向 commit 4eb5d1242f49745f5bceb2134e2db5f189952478，target 必须是新目录；build 依赖同仓库 WSP18 的已固定 author_support 和 upstream word I/O。已有协议/资格都是 create-only，不应用重跑覆盖。需要在另一 linker 环境重建时，若 image 与 receipt 身份不同，应单独报告，不能拿另一个自洽 build 冒充本次资格。

云端集成 CLI：

```bash
python -B run_checkpoint.py \
  --research-root /path/to/bound_research \
  --incumbent "$HEPTA_PRIVATE_INPUT_ROOT/CANDIDATE.json.gz" \
  --target /path/to/frozen_native_target \
  --output /path/to/fresh_public_run
```

源获取器须显式传入 INTEGRATION_PROTOCOL_FROZEN.json；默认的 kernel PROTOCOL_FROZEN.json 没有 model source_binding。科学子进程固定一个 CPU，使用协议内的 Python/NumPy/SciPy 版本。target 同时核对 build receipt 与 image，不只核对两者内部自洽。

### 云端准备与独立 host 验收路线

[cloud_payload.py](cloud_payload.py) 将 13 个冻结科学源、两个协议、原资格回执、原 Python bootstrap 和三个已合格 native target 文件组成 20 成员的固定 bundle。公开 payload 只有代码与证据，不含模型数组；候选仍要求完整私有输入。Kaggle 版本拟通过显式 kernel-source 挂载原 WSP26 输出，核对整个 ZIP 与候选 gzip 双重身份。[云传输协议](CLOUD_TRANSPORT_PROTOCOL.json)、[独立静态审阅](evidence/CLOUD_TRANSPORT_REVIEW.json)

同资源通道的 WSP27 提交已返回 429，并在原任务远端核对时遭遇 kernels.get 403；WSP28 没有发起云端提交。Colab 最新 CPU 评价存在 ready 账号，但当前 router 不支持该完整私有输入 manifest。为推进独立的原生验证，另冻结 [host_runner.py](host_runner.py) 和 [host 运输协议](HOST_TRANSPORT_PROTOCOL.json)，在 ROG 读取已有的同一私有候选。它使用同一 source bundle、同一合格 image、同一科学协议及原 hash-pinned Python3.12.16；固定 NumPy2.3.5、SciPy1.17.0 和一个 CPU。

此处只准备一次 run_checkpoint 调用，不调用 WSP27、不求解 LP、不生成或安装参数；cloud payload 只作为已固定源与 native code 容器解析，不执行其 main。两个运输方案不能重复计为两轮科学实验。准备与语法/身份核查不代表 1,500 行已执行，也不代表云端成功。

### 首次真实 host 集成的拒绝结果

UTC 2026-12-14 07:48:47 至 07:51:07，ROG 使用已公开 commit `bf2e5766ba545ae71fcbecf24ec17e4c78fe1a3b` 的固定运输代码执行一次。完整运输用时140.706秒，包含解释器下载、源获取及NumPy/SciPy安装；这不是原生验证耗时。[运输回执](evidence/host_v1/TRANSPORT_RECEIPT.json)

子进程实际启动，Python3.12.16、NumPy2.3.5、SciPy1.17.0、科学源和原候选身份检查通过；随后在 `prepare_only_frozen_old1004` 抛出 `fixed action/feature identity differs`。原协议把 target 与 H 的两个哈希检查放在同一错误消息下，因此该回执不能区分是哪一个不同，也不能先认定CPU、libm、BLAS或模型权重是根因。[原始失败](evidence/host_v1/run/FAILURE.json)、[完成记录](evidence/host_v1/run/COMPLETE.json)

**native calls=0，LP calls=0，参数修改=0，原候选字节不变。** 这是一轮进入实际基线准备后被身份门拒绝的联通，不是原生数学内核算错，也不是完整模型验收通过。宿主artifact创建和外层return0仅表示失败证据完成打包，不能替代科学pass。8,023-byte ZIP的完整SHA、11个成员、内部manifest和公私边界已经核对。[归档核验](evidence/host_v1/ARTIFACT_VERIFICATION.json)

原冻结协议不修改、不覆盖、不重试。下一步单独诊断 target/H/graph 的身份差异，再决定是否需要独立的平台复现协议；不能把观察到的新哈希写回旧协议来制造通过。

既有 Runtime Rust artifact patch/restore 仍负责其自己的持久化路径；本目录新增的是一个实际 HIA 整数检查内核。原生 LP、完整 HIA forward、整个 NDU 全局 gate 和 crash-atomic 模型事务均不在本组件的完成声明内。


## 后续独立诊断：原失败保持失败

[WSP30 首次诊断](../wsp30_platform_identity_diagnostic/README.zh-CN.md)完成了同两 world、1,004 状态的分项核查：每个 world 的九项非 H 身份匹配，只有 H 的存储字节 hash 不同。目标动作、状态顺序、动作映射与两套环境图均匹配。因旧参考 H 数组缺失，差异幅度、ULP 与具体库根因未确定；同平台 actual/checked score 差不构成跨平台误差界。

WSP30 没有调用 native、求解或改参。原 WSP28 的首次身份拒绝及全部失败证据保持原样；本段不将失败改写为通过，不替换冻结期望值。当前平台重新核验原候选需另行冻结完整数值身份、1,500 个 Q 比较与 1,284 个固定 terminal 比较。
