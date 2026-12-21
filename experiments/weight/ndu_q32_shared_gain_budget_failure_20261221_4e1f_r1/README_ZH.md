# Q32 共享输入增益核：R1 原生预算失败完整记录

日期：2026-12-21。事件 `wsp4e1f-ndu-q32-shared-instant-gain-20261221-r1`。

**结论：本次没有通过固定 256 案例资格。** 正式评价完成并返回完整报告，但报告明确为 `budget_exceeded`、`planned_workload_complete=false`。最后一个 candidate native 预期 trap 子进程被预算门停止；所有原始失败、成本和准备源均保留。保存测量的独立整数 oracle 后验校验没有启动。

## 实现和证据范围

两个 HIA 入口计算共享同一整数 I 时，两次 Q32 舍入并截断的单步值之差在完整整数区间 J 上的精确极值。首版域限定 |L|、|H|、|eta|≤2^60，D∈[0,2^32]，U/Uprime∈[L,H]，且 J 和 J+eta 都位于 [L,H]。公开 L=H 允许退化为零。稀疏相关输入只获得外界；没有扩展到全部 i64 gain 输入。

私有 Q32 step 函数对象完整复用，新增两个八参数 wrapper。模块为 3 函数、2 导出、280 操作。数学证明、人工整数案例和当前原生执行是不同层次的证据；本次预算失败不推翻数学推导，也不能被改写为原生通过。

`METHOD_ZH.md`、生成器、oracle、workload 及 postcheck 源保留冻结时的原字节，所以其中 PREPARED/尚未执行的措辞是历史状态。实际终态以本文件和 `RESULT_PUBLIC.json` 为准。发布没有重新运行生成器、oracle、Core、VM、native 或模型。

## 一次正式执行实际完成了什么

| 阶段 | 显式调用数 | 实际状态 |
|---|---:|---|
| Candidate 导入 | 1 | 完成 |
| Core admission | 1 | 按安装 profile 通过 |
| 显式 native emission | 1 | 生成 object 与 shared object |
| Encoding check | 1 | 同实现重新发射并链接，字节相同 |
| Evaluate | 1 | 完整失败报告：预算超限 |
| 保存测量的独立 oracle postcheck | 0 | 因上游未完成而未启动 |
| Model / optimizer / adoption | 0 | 未执行 |

Encoding check 内部确有重新发射，不能把“显式 emission 一次”宣传成整个流程只构建一次。Core admission 和同实现重发射也不等于独立机器语义证明。独立 machine refinement 未请求；继承 helper 的 `int.shr.checked` 及当前 profile 的函数数、ABI 参数数限制仍明确保留。

## 256 行报告不等于 256 案例通过

| 保存角色 | 正常 returned | 预期 trapped | budget_exceeded |
|---|---:|---:|---:|
| baseline native | 232 | 24 | 0 |
| candidate native | 232 | 23 | 1 |
| baseline VM | 232 | 24 | 0 |
| candidate VM | 232 | 24 | 0 |

原报告保留 256 observation 行、1,024 个角色记录。正常 scalar native 调用实测共 464 次；48 个隔离 native trap 进程均有启动记录，其中 47 个观察到 trap，1 个被预算停止。该停止进程是否已进入 native 函数未知。两份 VM 完成顶层案例共 512 次。记录条数不能替代实际调用数。

唯一未完成项为 index 255、`ndu_q32_shared_gain_upper` 的 candidate native。冻结 u64 输入是 `[0,1,0,0,0,1,18446744073709551615,1]`，预期 trap。baseline native 退出 −6，两份 VM 均报告 bounds trap；candidate 子进程退出 −9、回收已确认，其记录墙钟为 1,164,647,616 ns。−9 在这里是有明确预算终态的停止，不能据此宣称 OOM、算法死循环或数学反例。

Baseline 与 candidate 指向同一 native 字节，目的为新 ABI/语义资格，不是模型质量比较。尚未进行独立冻结 oracle 全四路返回值校验，故不能从状态计数宣称 232 正常返回值已获独立 oracle 验证。

## 成本口径

| 原记录 | 数值 | 范围 |
|---|---:|---|
| baseline native 子进程墙钟和 | 29.996323254 s | 正常进程加 24 个 trap 进程 |
| candidate native 子进程墙钟和 | 29.989378667 s | 正常进程加 24 个 trap 进程 |
| native 子进程墙钟和 | 59.985701921 s | 冻结 native budget 为 60 s |
| 两份 VM 子进程墙钟和 | 22.865371294 s | 与 native 进程记录分开 |
| 上述不重叠子进程墙钟和 | 82.851073215 s | 不是整事件墙钟，也不是 CPU |
| 正常 scalar 调用的嵌套计时和 | 0.001770701 s | 已包含在 native 进程内，不再相加 |
| 整事件 CPU / 整事件墙钟 / Agent token | null | 原证据不足，保留未知 |

原报告另有 reference section 墙钟 22.870149232 s；它与子进程墙钟采用不同取样区间，不能混写。首次事后记账脚本错误地要求两者相等，失败脚本和输出已保留；修订只分别列出两个原字段，没有重跑科学操作。

native 进程墙钟和接近 60 s 是直接观测。是否及如何按同一个剩余预算递减，需另读实际固定 runner 源；本版尚不把原因推断写成源码证实结论。独立 R2 若获授权也必须是新的预算事件，R1 永久保持失败，不能静默续跑或删除成本。

## 可恢复性与复现边界

`PRIVATE_EVIDENCE.json` 给出已保存原始完整包的字节数和 SHA。包中含发布前 Library 前置、原授权、所有正式原回执、883,746 字节完整 measurement、Core、native/object、build/evaluation receipt，以及环境重连后的恢复来源。完整 measurement SHA 为 `95a14392735ddcbb884052ab36658f9839b1a4f5a4aedcaddc85c4cab3442e4d`。

公开 HIA 源有末尾换行，为 40,905 字节；正式 canonical Core 为 40,904 字节，两个 SHA 分别绑定，不假称原字相同。公开 source 是此一次事件所用原件；后验 owner/qualifier 只是未执行的冻结程序。将来复现需要独立事件、实际安装 context/profile 身份和明确预算，不能复用原 once key。

本结果没有神经网络 forward、参数编辑、NDU 收益、训练对照、速度优势或生产采用结论。它保留了可检查的有限域实现、成功完成的前序工具门，以及原生资格在资源门上的具体未闭合点。
