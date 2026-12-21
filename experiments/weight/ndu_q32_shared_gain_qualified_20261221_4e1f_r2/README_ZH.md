# NDU Q32 共享输入 gain：固定 256 案例资格完成

日期：2026-12-21。事件：`wsp4e1f-ndu-q32-shared-instant-gain-20261221-r2`。

本事件完成两个共享输入收益差入口的有限原生资格。完整测量及一次冻结的保存结果校验表明：256 个案例中，232 个正常返回、24 个预期 trap，在 baseline native、candidate native、baseline VM、candidate VM 四个角色下均与事前固定的独立整数 oracle 一致。共核对 1,024 条角色记录。baseline 和 candidate 指向同一份机器码，正式 outcome 为 `unchanged`，adopt 为 false。

R1 保留为预算失败；R2 是明确登记的新 context 与新工程事件。此处未执行模型、训练、参数编辑或新增世界评价，也没有模型能力或速度收益结论。

## 1. 数学与实现范围

令 \(S=2^{32}\)、\(B=2^{60}\)。固定整数 \(D,U,U',\eta,L,H\)，并令 \(I\) 遍历完整的整数区间 \(J=[J_{lo},J_{hi}]\)。输入满足

\[
-B\le L\le H\le B,\quad |\eta|\le B,\quad
0\le D\le S,\quad U,U'\in[L,H],
\]
\[
\varnothing\ne J\subseteq[L,H]\cap[L-\eta,H-\eta].
\]

比较同一输入 \(I\) 上的两个裁剪更新：

\[
\Delta(I)=\operatorname{clip}_{[L,H]}
\bigl(I+\eta+\operatorname{RNE}(DU'/S)\bigr)
-\operatorname{clip}_{[L,H]}\bigl(I+\operatorname{RNE}(DU/S)\bigr).
\]

记 \(a=\operatorname{RNE}(DU/S)\)、\(b=\eta+\operatorname{RNE}(DU'/S)\)，
\(p=\min(a,b),q=\max(a,b)\)。则

\[
g(I)=\max\{0,\min(H,I+q)-\max(L,I+p)\},\quad
\Delta(I)=\operatorname{sign}(b-a)g(I).
\]

\(g\) 的最小值在区间两端，最大值可在
\(\operatorname{clip}_{J}(L-p)\) 取得；负号分支交换上下界。
域约束使关键中间加减绝对值不超过 \(4B<2^{63}\)。
\(L=H\) 合法并返回零。原 Q32 step helper 对象逐字复用；两个新增入口与该 helper 共三函数、280 个操作。

精确极值及中间整数可达性的数学主张仅适用于固定上述参数及完整整数区间 J。若真实输入存在额外关联、稀疏支持或只能访问 J 的部分点，返回值是保守外包界。该 gain 接口没有扩展到任意完整 i64 域。

## 2. R1 失败与 R2 的唯一区别

[R1 原失败发布](https://github.com/TrillionniumFoundation/hepta-runtime/commit/e4e5060bc1c5c079bcdc743aebbaac834f9da26c)保持原样：native 共享阶段预算 60,000 ms，48 个预期 trap 子进程已启动，47 个观察为 trap，最后一个为 budget stop；计划没有完成，后验 oracle 检查未执行。

R2 只把 native **共享阶段**预算改为 90,000 ms。案例、顺序、参数、oracle、HIA、warmup=0、repetitions=1、268435456 B 内存门及其他冻结预算不变。它不是每个 trap 单独拥有 90 秒。固定 runner 从共享阶段剩余时间派生子进程 CPU 硬限，因此该派生值随共享预算变化，不能称 CPU 硬限数值不变。

实际安装源码的控制流已核实：所有正常批次和隔离 trap 调用共用一个递减的 native deadline，子进程通信超时后终止其原进程组并回收。R1 的预算错误与退出状态相符。仅凭这些记录不能断言某个内核陷入循环、发生 OOM，或精确定位 trap 子进程启动时间花在哪一层。

旧 native/build/verification receipt 绑定旧 context。因此 R2 新建 context，并重新执行一次 Core 准入、emit 和 encoding check；encoding check 内部按原实现重发射。R2 没有重新导入候选。evaluate 前，完整 Core、object、native 字节已回读并通过冻结身份门：

| 文件 | 字节 | R1 与 R2 共同 SHA-256 |
|---|---:|---|
| Core | 40,904 | `b4c77e150d1e96dfd39765bafcbba294fd36921d14fb499a3b48deaf46bd90b0` |
| object | 12,208 | `37ebe952e1c6990984e537ecbc028af9f06fb4ba908367f1a82a33346520f9cc` |
| native | 22,056 | `3c4185bae73e979ad5544f58f17aaa14ba1af8eb34265f785e142c8ba1cf4d8e` |

完整 release-inclusive prelaunch 包于首次 context 创建前保存。每个科学阶段仅执行一次；未知状态按原 job 对账，没有另 key 重发。

## 3. 实际计数和独立后验

| 角色 | 正常返回 | 预期 trap | 非完成 |
|---|---:|---:|---:|
| baseline native | 232 | 24 | 0 |
| candidate native | 232 | 24 | 0 |
| baseline VM | 232 | 24 | 0 |
| candidate VM | 232 | 24 | 0 |

记录数与执行数分开：正常 native scalar measured_calls 共 464；预期 trap 子进程启动并观察为 trap 共 48；VM 顶层案例共完成 512。没有独立插桩证明每个 trap 子进程内部的函数入口时刻，不能把四列角色记录简单当成四次相同成本的原生调用。

原完整测量为 883,715 B，SHA-256
`09f3dcc234955ed40a484a9b311ced7f41978b3c587af6ce744e5a77106833b4`。
冻结后验 owner 只读取该保存文件，不执行原生、VM 或模型。它执行一次，exit=0、timeout=false、child_reaped=true；逐行检查索引、函数、全部 u64 参数、四角色状态与整数返回值，并核对 VM Core 身份。原后验结果 1,400 B，SHA-256
`66c219d517d777a6fdfc6a6e49dd15316a809848262885833f701e9a9004a8fe`。

Core 准入是安装检查器的接受谓词；encoding check 是同一实现的重发射字节一致性。两者与这次有限案例通过都没有提供普遍 Core-to-machine 语义精化证明。本次没有请求独立机器语义精化，不能用 encoding check 替代该证明。

## 4. 成本保留

| 已记录口径 | R1 | R2 | 两事件合计 |
|---|---:|---:|---:|
| native 子进程墙钟，秒 | 59.985701921 | 59.821596965 | 119.807298886 |
| VM 子进程墙钟，秒 | 22.865371294 | 22.970256471 | 45.835627765 |
| 上述不重叠 child-wall 合计，秒 | 82.851073215 | 82.791853436 | 165.642926651 |
| 正常 native scalar measured_calls | 464 | 464 | 928 |
| trap 子进程启动 | 48 | 48 | 96 |
| trap / budget stop | 47 / 1 | 48 / 0 | 95 / 1 |
| 保存结果后验执行 | 0 | 1 | 1 |

这些是子进程墙钟样本，不是整个事件 CPU、研究总墙钟或云计费。正常 ctypes/FFI 内部 elapsed 已包含在 native process wall 中，不重复相加。R2 的 reference section 另采样为 22.974172583 秒，与逐 VM child-wall 的 22.970256471 秒不是同一口径。

R2 后验回收 child CPU 为 0.099552 秒，owner wait wall 为 0.11824509299913188 秒。内部 qualifier CPU 0.032089369 秒、wall 0.032957129 秒属于嵌套采样，不再加到外层。完整事件 CPU、agent/model token 成本仍为 null；未展开与本事件无关的服务历史账本。

R2 native child-wall 合计低于 60 秒并不证明它在旧 60 秒 phase deadline 下也会完成，phase 还包含宿主开销及不同采样边界。本实验没有执行这个反事实，也不报告速度提升。

## 5. 证据与恢复范围

`RESULT_PUBLIC.json` 是实际保存结果的计数投影；`source_posthoc/summarize_completed_run.py` 仅重建计数和成本，不运行案例。旧 R1 结果原字同时保留。公开目录中的 HIA、人工 workload/oracle 和主要科学源码与事前冻结字节一致；原 METHOD 与准备 summary 的 PREPARED 状态是执行前快照，当前终态以本报告及 RESULT 为准。

执行完成后本地临时目录发生重连清空。完整测量和正式回执从已保留的原工具返回恢复；两个后验 JSON 按原序列化格式恢复，并强制匹配此前记录的长度和 SHA。另在自有远端目录保存了这些相同字节，恢复没有重新运行 evaluate 或 postcheck。完整冻结 prelaunch、原过程回执、恢复说明与私有原始测量的保存状态见 `PRIVATE_EVIDENCE.json`。部分未逐字外存的瞬态本地辅助文件单独登记为未恢复，不伪造其原 hash 或采样时间。

本结果提供了一个受限共享输入 gain 算子的实现资格。真实 Checkpoint 到该整数合同的映射、全策略状态覆盖、端到端 NDU 收益与未见数据效果，仍需独立协议验证。
