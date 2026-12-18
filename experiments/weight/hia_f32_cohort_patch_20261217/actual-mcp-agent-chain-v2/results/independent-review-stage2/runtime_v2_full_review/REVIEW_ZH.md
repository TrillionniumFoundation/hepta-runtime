# HeptaRuntime MCP → HIA → T6 评价 → 恢复：完整保存证据独立复核

结论：**PASS_SAVED_EVIDENCE**。本复核绑定 v2 协议 `a204f16a0835b31fb67f28c59910e65a9afb594beda2b3c823f0836dec3a8c18`，独立读取完整原件，没有导入项目执行模块，也没有新增 Actor、HIA、MCP、solver、策略值 DP、世界或随机数调用。0.119 秒是本次保存证据核算耗时，不是原实验耗时。

## 完整性与物理语义

逐项核对归档 manifest 的 192 个 payload 文件、5,347,726 字节及 manifest 本身，共 193 个文件。对 128 个配对轨迹核对实际记录的 independent/learned law、latent 第六时刻的真实符号，以及两策略使用同一已记录 tape 的 completion。没有重新抽样或重算 tape 的生成概率。

对 256 个完整 episode 的 1,792 条保存边，以独立代码代入原任务状态转移规则，逐项检查合法 mask、最小下标 argmax、READ 发起与到期时点、pending、budget、history、failure、elapsed、charges 和末端状态。256 个终端结果均按真实 deadline-six label 重新核算 reward − charges，与保存的 binary64 utility 及 Campaign 的精确有理数行一致。所有终端均为实际完成状态，未把 tick 6 的决策前状态当作终止。

| 固定 law | 父本正确数 | 候选正确数 | 父本平均 utility | 候选平均 utility | 平均变化 |
|---|---:|---:|---:|---:|---:|
| independent，64 对 | 45 | 54 | 0.35625 | 0.51750 | +0.16125 |
| learned，64 对 | 35 | 53 | 0.04375 | 0.48625 | +0.44250 |
| 两 law 合计，128 对 | 80 | 107 | 0.20000 | 0.501875 | +0.301875 |

父本的每条轨迹均为 6 次 WAIT 后 SUBMIT_0。候选每条轨迹均请求一次 READ；independent 成功完成 64 次，learned 完成 61 次，另 3 次记录为失败。候选的总正确数增加 27，因每次由错误改正确令 reward 增加 2，平均 reward 增量为 `27/64 = 0.421875`，平均累计费用增加约 `0.12`。这解释了平均 utility 增量，而非仅凭头部代理损失推断改善。

配对变化并非逐条支配：42 对约 `+1.88`，71 对约 `−0.12`，15 对约 `−2.12`。精确平均 utility 增量为 `348038179203191957/1152921504606846976`；费用和最后一次 binary64 减法的舍入在 JSON 中单独保存，平均最终减法残差为 `37/1152921504606846976`。这些是同一个已曝光世界/固定种子的描述性结果。

## 修改、原生调用与恢复

逐项核对 5 次原 owner 请求/响应及完整 stdout/stderr 哈希，顺序为 patch、两次 candidate subject readback、restore、restored subject readback。独立按 tensor offset 重建保存的正向与逆向 manifest：两者均覆盖 98 个 F32 词、327 个改变字节，候选和恢复文件均完整为 17,592 字节、4 tensors、4,324 词。

父本和完整恢复文件 SHA256：`f4ffb8bb33d261299accdef21610ab4b09f7e090848664e719a0dc91cad83bfa`。候选 SHA256：`c8d2671877b8397a81b7d762e498c0a08e0b045c3da368e6a2de306917d73dac`。恢复文件与父本逐字节相同，正向/逆向回执绑定同一 HIA kernel 与 profile，两个 packed snapshot/output 哈希互为逆序。精确完整参数改动平方为 `73786956081774525137/1180591620717411303424`，符合半径 `1/4`；原生整数预算表示与该有理数完全一致。

6 次 MCP 的完整 wire、request ID、参数、返回对象和哈希绑定一致；完整 `rea_read_model` 字节等于父 checkpoint。保留的两个负面调用被拒绝，最终 ridge 请求/响应与实际 F32 head 完全对应，Belief 的 49 个词保持相同。两个原 stdio session 的关闭、原 reader join、恢复单线程记录与预先声明的生命周期一致。v1 的 `NUMERIC_PROCESS_NOT_SINGLE_THREADED` 失败及零 provider episode 计数仍在归档内。

“恢复”在此指 owner 经逆补丁生成的研究 artifact 恢复为完整父本。回执同时明确原 source 文件与 incumbent pointer 从未被修改；本复核不将其表述为线上服务部署和回退。

## 门控和边界

唯一门控参数仍为 `[128, 78960, 40320, 0, 3000, 5]`，返回 `0`。第一阶段独立算术审核已确认拒绝条件；本阶段把这些参数、Campaign 回执、原 owner 自动恢复回执与完整轨迹连接起来。软件链路资格通过与候选的模型质量准入是不同字段：`native_gate_passed=false`、`statistical_admission_passed=false`、`production_eligible=false`。

本次只复核保存证据的内部一致性。没有重新计算 Actor 的 q；没有重新生成随机 tape；没有外部签名或同 UID 恶意修改防护的独立证明。原生语义核验覆盖固定 renewal endpoint 结构与 7 条已声明行，不能外推为通用 First-Passage/Reset、一般递归 NDU 或任意模型电路理解。既有固定数据上的效用提升也不构成独立前瞻泛化结论。

审核源码第一轮在 `PATCH_REQUEST.json` 的包装层适配处停止：文件保存完整 `{op, params}`，第一稿错误地只比较 `params`。机械修正及原源码 SHA 在 `RUNTIME_FULL_REVIEW_ADAPTATION.json` 保留；没有修改任何原实验、候选或门控数据。
