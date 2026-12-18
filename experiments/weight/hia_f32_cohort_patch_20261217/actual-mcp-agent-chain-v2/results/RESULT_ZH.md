# 实际 MCP → HIA owner → 完整 Fit53 → 自动恢复

## 结论与范围

固定源码、固定安装和固定 checkpoint 的实际软件链资格通过。原有 stdio MCP 完成完整模型检查/读取、解析状态回放和一次原生 ridge 规划；严格映射器将结果转为完整四张量模型中的 98 个 F32 词编辑；已获资格的 HIA CLI owner 实际发布候选；原 FP64 Actor 消费全部 4324 个 F32 存储词并完成 128 对 T6 episodes；原 Campaign 的唯一 HIA 门控拒绝后，原 owner 自动生成与完整父本逐字节相同的恢复 artifact。

本次固定、已曝光样本的平均 utility 从约 0.2 变为 0.501875，平均增量约 0.301875。统计门控仍返回 0，`statistical_admission_passed=false`，`production_eligible=false`。软件链通过、描述性收益提升和模型准入是三个不同结果。没有修改生产模型、incumbent pointer 或训练/交易服务。

此阶段是 **原生 MCP Rust planner + 原 HIA CLI owner 的研究绑定**。执行时生产 MCP 的 cohort 路由仍为 Rust。后续 d33da477 单独冻结了可选 operator HIA 安装接线；其验证结果不包含在本报告中，也不倒推改变此处使用的二进制。

## 固定身份和执行边界

v2 协议 SHA256 为 `a204f16a0835b31fb67f28c59910e65a9afb594beda2b3c823f0836dec3a8c18`，执行前源码/协议提交为 `ba1c3c885c9122e1052319ab02e0d057c0bfe6f6`。执行 job 为 `1a286c19b2c-774e-3d3d`，实际耗时 40.0776446 秒，terminal exit 0。固定 MCP 二进制为 `a002f38b837fd991114cafffa4b7af7a0172e6669cc77d919a94de41c908c543`；原 owner 为 `1613149a428116d9c0b6e1ae87a5c61ddd43038578c643b5484f5b3c3d02d200`。

完整父本 SHA256：`f4ffb8bb33d261299accdef21610ab4b09f7e090848664e719a0dc91cad83bfa`。候选 SHA256：`c8d2671877b8397a81b7d762e498c0a08e0b045c3da368e6a2de306917d73dac`。父本、候选、恢复文件均为 17592 字节，包含 `w1[48,85]`、`b1[48]`、`w2[4,48]`、`b2[4]` 全部四张量。

HIA kernel SHA256 为 `3328b2689f05799479ad4f46ca501cf2d65038ce2d0747432cda6d7f2264420b`，profile SHA256 为 `c2ac4c38ae57e9e092d308cedd4d3f39d7a71ea783b12d0bbc9155defdabea56`，正向和反向编辑使用同一安装。

原生语义回放固定为已曝光 old_00 的 7 条 WAIT 前缀。85 features、48 hidden+bias、6 Q、Belief 与原 Actor 对齐：features/state 最大差 0，hidden/Q 最大绝对差约 1.11e-16，Belief 约 5.55e-17，均通过事先冻结的 2^-38 界，并核对合法动作的 first-max 一致。所有比较先检查有限性及完整形状。

一次 ridge 使用 7×49 features、4 个输出、lambda=1/64、global radius=1/4；目标为 native own-table fixed-renewal teacher 的合法 WAIT/READ/REPAIR 值。Belief 的训练权重全部为零。最终只改变 WAIT/READ 两行：`w2` 96 词、`b2` 2 词；W1、b1、Repair 和 Belief 的 49 词完全未变。全局精确平方增量为 `73786956081774525137/1180591620717411303424`，其平方根约 0.249999965758，严格不超过 1/4。

该 teacher 与 7 条状态不覆盖完整 First-Passage/Reset、带 pending/观测的所有状态或全局递归 NDU。此结果不能称这些模块已经普遍修复，也不能证明任意权重电路被自动理解或获得全局最优编辑。

## 完整 episode 结果

评估仍使用原完整 T6 provider、不可变 physics template、F32 存储→FP64 原 Actor 执行、固定种子 0..127。偶数种子使用 independent law，奇数使用 learned law，各 64 对。双方共享完整外生 tape；Actor 只能看 public/因果状态，READ 完成仅在 due 时注入；终端 utility 按真实 latent x6 的符号计算。

| Law | 父本正确数 | 候选正确数 | 父本平均 utility | 候选平均 utility | 平均变化 |
|---|---:|---:|---:|---:|---:|
| independent，64 对 | 45 | 54 | 0.35625 | 0.51750 | +0.16125 |
| learned，64 对 | 35 | 53 | 0.04375 | 0.48625 | +0.44250 |
| 合计，128 对 | 80 | 107 | 0.20000 | 0.501875 | +0.301875 |

父本始终 WAIT 六次再提交 0。候选每条 episode 请求一次 READ，再完成其余决策。正确数增加 27，对 reward 的均值贡献为 27/64=0.421875，平均费用增加约 0.12，形成上述净增量。42 对约 +1.88、71 对约 −0.12、15 对约 −2.12，故候选并不逐条支配父本。

本轮实际计数为 6 次 MCP 工具调用、7 次单独对齐预测、1 次 ridge、5 次 owner 调用、1 个 Campaign slot、1 次 HIA gate、256 个完整 episodes、1792 次 episode forward、257 次完整 checkpoint parse、128 条共享 tapes。梯度步数与新科学 entropy 均为 0。固定已曝光世界/种子上的数字只作软件资格和描述性分析，不能作为前瞻泛化统计证据。

## 原门控为什么拒绝

原参数 `[128,78960,40320,0,3000,5]` 分别表示 n、正量化差之和、负量化差绝对值之和、最小增益单位、utility 差的单侧范围界、alpha bits。每对差按 floor(delta×1000) 向下量化。范围界来自预冻结 utility∈[-2,1]，所以 bound=3000；它不是权重 L2 半径。family bits=4、slot=1 得 bits=5，原 slot alpha=1/32。

参数范围和总量检查均有效；cap=384000，绝对差总和 119280。正 excess=38640，原 HIA 比较的左侧为 `2×38640²=2986099200`，右侧为 `128×(2×3000)²×5=23040000000`。严格大于条件为假，因此正常 reject 0，而非 invalid 2。该冻结门要求均值 excess 大于约 0.83852549，当前量化均值 483/1600=0.301875 不足。

保留相同样本与候选，未调整阈值、事后缩窄 utility 界、增加样本或重新调用 gate。原 adapter 按拒绝自动执行反向编辑。这里的恢复是研究 artifact 逐字恢复父本；原 source 和 incumbent 本来就未修改。

## 失败、复核与剩余接口边界

v1 在原 stdio client reader 仍存活时触发 `NUMERIC_PROCESS_NOT_SINGLE_THREADED`，实际 0 episode、0 ridge、0 owner、0 gate。v2 只调整会话生命周期：先关闭原 child、确认退出并 join 精确拥有的 reader，然后才进入数值阶段；第二次使用同一 immutable binary，规划后再次关闭/归并线程，再调用 provider。原单线程数值门没有放宽，v1 完整输出保留。

原 v1 启动曾返回 launch_unknown，随后用原 launch identity 加未来执行 fence；历史 unknown 不改写为“未执行”。受控 continuation 的实际数值失败与 v2 成功分别保留。归档收集另有连接/重复路径失败；最终只读采集按同名同字节去重，没有重跑模型。

两阶段独立复核分别检查精确 Fraction 行、门控与完整 F32 字节，以及 193 个原始归档文件、1792 条保存状态边、256 个 true-label 终端、5 个 owner 回执、正反 98 词/327 改变字节、完整恢复、6 个 MCP wire/result 和两个 session 生命周期，全部通过。复核不重新调用模型/solver/HIA，也不声称重新生成 tape 或独立重算 Actor Q。第一版复核器的 envelope 适配错误及机械修正亦保留。

原 MCP request/result 由同一拥有的 pipe、call ID、固定二进制与 client 源绑定；Rust planner 摘要是原 Rust 序列化规范，未伪称 Python canonical JSON 等同。保存记录不是外部签名，不抵御拥有研究目录写权限的敌对 host。

主线 `9c0ebc58` 保存了父源码 `dca160a9` 的 Linux 双 feature 全套、macOS focused 和后续 required release 成功证据；与本次 659 文件冻结比对为 619 相同、40 不同或缺失。HIA patch 模块及两个 owner 示例不在被测 main，server/cohort/config 等也不同。因此主线一般 Rust 验证已有成功证据，但不能转成 PR477/HIA 本源的全套 gate。完整差异清单附在本包。

归档保留全部原始模型/轨迹/回执、Python 依赖闭包、HIA patch 和 gate 共享库、完整 native 源文件 manifest 和关键源码。91MB MCP 与 13MB owner 二进制不嵌入；其固定 SHA、构建记录和源码定位均保留。无需重复下载已保存的 owner/旧 provider 历史包。
