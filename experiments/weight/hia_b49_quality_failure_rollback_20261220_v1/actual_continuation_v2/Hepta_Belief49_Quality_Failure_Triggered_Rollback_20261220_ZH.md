# Hepta B49：保存质量失败触发的原生 owner 自动逆变换

日期：2026-12-20。本文报告一次真实 continuation 的实际终态；最初控制器失败及其成本完整保留。

## 已完成的功能

固定 B49 候选在原 2,288 行保存结果中只有 2,186 个目标匹配，原 BP4 为 2,267；候选修复 5 行，同时令 86 个原先正确的状态回退。隔离研究 owner 的控制器完成全部保存输入、行身份、模型身份及质量规则验证后，实际产生 `rollback` 决策，随后才启动 MCP 并调用一次 `weight_cohort_restore`。原生 HIA 执行一个 49-word 逆向批次，产生新的不可变恢复工件；恢复文件的全部 17,592 字节等于原 BP4。

continuation 的实际 desktop 作业 `1a2952185d0-d253-b61` 正常退出 0，stdout 1,030 B、stderr 0，日志完整且持久。实际 `RESULT.json` 为 5,753 B，SHA256 `361bd5a0493504d2b1e7af4643c0074b49c67b7382afef66b3a429dfdb6ddf1b`。`functional_result_passed=true` 与完整归档完成均已成立。

这是保存质量验证驱动的研究工件恢复功能资格。固定候选的模型质量仍被拒绝，NDU、生产准入和全 HIA planner 完成标志仍为 false。没有修改生产或 incumbent 指针，没有训练、模型前向、argmax、DP、优化器或新构建。

## 首次失败与最小续验

首轮实际 key 为 `wsp601614-belief49-quality-failure-rollback-20261220-v1`，作业 `1a2950da7f9-d253-a7e` 退出 2。其唯一原始 patch 已成功，候选全字节等于预先固定的 b980 文件，但保存结果验证器在行身份 schema 检查失败，因此当时没有形成质量决策，也没有执行 inverse。

缺陷来自新验证器：它要求全部行都只有四个字段。原数据前 1,387 个 `design161` 行确有四字段，后 901 个 `fresh128` 行还有 `source_policy` 与 `world`，共有六字段。原数据及其哈希没有错误。v2 仅修正按 domain 验证 schema：设计行四字段；fresh 行六字段，新增字段严格核对原 policy 集合与 `iid_00..63` / `ood_00..63`。原质量规则、行序、原输出、候选与 BP4 均未改变。

续验 key 为 `wsp601614-belief49-quality-rollback-schema-continuation-20261220-v2`。它在执行前、后核对同一旧根目录的 65 个固定文件，包括原已执行 MCP 二进制；本地回收独立核对其中 64 个小文件，94,763,328 B 二进制未重复下载。执行复用首轮已创建的候选工件和原先冻结、尚未使用的 restore request ID，没有重新 patch。

| 调用或结果 | 首轮失败 | 本次续验 | 累计 |
| --- | ---: | ---: | ---: |
| MCP 会话 | 1 | 1 | 2 |
| MCP 工具调用 | 1 patch | 1 inverse | 2 |
| 原生 49-word 批次 | 1 | 1 | 2 |
| 保存质量验证尝试 | 1，部分后拒绝 | 1，完整通过输入校验 | 2 |
| 完整保存质量决策 | 0 | 1，拒绝候选 | 1 |
| 新模型 / argmax / DP / 训练 / 构建 | 0 | 0 | 0 |

两次会话各有 initialize、catalog 和唯一工具三条请求。首轮失败不是通过，续验成功也没有覆盖其原结果。首次 62 成员归档完整保留在新的联合归档中。

## 质量失败如何触发 inverse

验证器实际对 2,288 行执行 4,576 个 action-label 整数相等比较。它读取原完整保存动作与标签，不重新推断或从结果摘要反推动作。下表的 SAME50 是完整集合的子集，不额外计入总行数。

| 保护范围 | 行数 | BP4 匹配 | 候选匹配 | 修复 | 回退 |
| --- | ---: | ---: | ---: | ---: | ---: |
| design161 | 1,387 | 1,386 | 1,346 | 0 | 40 |
| fresh128 | 901 | 881 | 840 | 5 | 46 |
| 完整保护集 | 2,288 | 2,267 | 2,186 | 5 | 86 |
| 原 SAME50 子集 | 50 | 46 | 50 | 4 | 0 |

预先固定的策略要求：原 SAME50 全通过、原 R4 门通过、原先正确状态零回退、总匹配数不下降。前两项成立，后两项失败。`QUALITY_VALIDATION_RESULT.json` 的 3,261 B 完整原字 SHA256 为 `bd62435a28d28c013dd305da6be4a2e69f7994611cfe63b27dc7a2cbdb15b7c2`；随后写入的 `RESTORE_DECISION.json` 649 B、SHA256 `c2da2efb0418fbbaf4c2ac8ea1a4ac305433f29920ceb76beff87f649a13525f`，记录 `computed_regressions=86`、`conditional_on_verified_quality_failure=true`、`unconditional_cleanup_restore=false`。

源码先完成该决策，只有 `decision == rollback` 才构造 MCP 客户端和唯一 inverse 请求。若输入校验失败或质量决策不是拒绝，程序不会执行 inverse。本次成功路径因真实保存质量失败触发，不是无条件清理，也没有伪造失败信号。

## 原生与工件绑定

候选原 SHA256：`b980a64de159f9f6c1b7aaf4881d088c62a5e64599d76549b46f4b0950635feb`。BP4 与恢复文件 SHA256：`1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134`。

候选工件为 `wc1_858717eca24534568ba7bf371a07151b34250bc7c284a987c00415339ac414ee`；恢复工件为 `wc1_c8bd238aa68ee7651d5a38f05b0efcd8593d548de386d42e4ed42d454694d91e`。恢复后候选原工件仍完整保留，原 BP4 文件不变。

inverse 使用原 request ID `5fc928dcce785655c9b34382a1cad522fd6eef8f06695539add65503357c57ff`。返回回执的 `hia_patch.batch_records=49`、`ffi_return_word=0`，kernel SHA256 `3328b2689f05799479ad4f46ca501cf2d65038ce2d0747432cda6d7f2264420b`；完整 manifest、native intent/outcome、request audit、请求开始/返回和最终全文件均已保存。控制器逐项核对原请求的 expected/replacement 反转，以及原 owner、artifact、source 和预算身份。原 source-centered R4 科学门与 owner 的 1.5 update L2 传输预算保持独立，不混称同一门。

MCP 正常 EOF、返回 0、reader 已 join，未使用 signal fallback。这不构成 crash recovery 资格。旧安装 binary SHA256 为 `b2eacdf7e84af91e89ce0e393fa292f79a811539d64bfa760263a50f884e4351`，本次没有重编译。

## 实际资源与失败成本

| 计量 | 首轮失败 | 本次续验 |
| --- | ---: | ---: |
| driver CPU 秒 | 1.545950358 | 1.304646037 |
| 已回收 MCP child CPU 秒 | 0.389888 | 0.281430 |
| driver wall 秒 | 35.531967875 | 17.188153573 |
| 归档前 cgroup CPU 秒 | 2.282060 | 1.828718 |
| 归档前 cgroup memory.peak B | 323,063,808 | 239,149,056 |

两次 driver 与 child CPU 合计约 3.521914395 秒，两个 driver wall 区段合计约 52.720121448 秒。它们不包含人工/源码修正与传输等待，也不代表端到端总 wall。cgroup 计量覆盖的作用域与进程 CPU 重叠，不能再次相加。两个已完成服务最终均已被回收，system/user 精确单位查询为 `not-found`，故没有声称取得归档完成后的最终 cgroup 总量。实际 ZIP 打包开销没有被隐藏成 0。

读取联合归档时，一次过高并发的只读 SSH session open 被拒绝；随后降低并发，按同一文件 version 完整回收缺失范围。这是终态后的取证传输问题，没有重新启动作业、模型或 inverse。

## 原件与资格边界

远端联合归档 `CONTINUATION_OUTPUTS.private.zip`：1,177,122 B、97 成员，SHA256 `0b0bc01ccfc9205ece19d49b16ab5975ae203406d65ad10c2490585a5a2ca037`。已通过 18 个固定-version 片段回收并重算整包 SHA，逐一核对所有成员原字与 manifest。原 b980 及恢复 BP4 都全 17,592 字节比较。全部回收、保存结果复核与归档步骤没有调用科学函数或原生内核。

准备原件 Library：`libfile_fde3_f-b91144c0a6f881918a508585ac945ba5_8da960a3c0b48191a74898256d846263`。首次失败完整证据 Library：`libfile_fde3_f-7ea201453d048191b2dd7fde02171072_8da960a3c0b48191a74898256d846263`。本次 root 准入原件 Library：`libfile_fde3_f-dc84285e34908191b533cf8a12e1848d_8da960a3c0b48191a74898256d846263`。

本资格证明固定输入上的“验证拒绝 → 原生 inverse → 完整原模型工件恢复”路径。它没有把 b980 的 86 个回退修好，没有验证未来任意数据质量，也没有让生产训练状态自动迁移。下一独立步骤是固定 BP4 / b980 与现有保存 H 的原生 Belief-only replacement 数值及策略迁移；该步骤须另冻合同、输入与有限调用预算。

## 独立保存结果复核

父协调器另行只读核验联合 ZIP 的 96 个真实文件、全部 64 个原小文件、原 request ID 与 49 个 expected/replacement 的完整反转、两份完整检查点、三条 RPC 及唯一 inverse。其 ROOT_SAVED_RESULT_REVIEW.json 为 1,716 B，SHA256 `db71058973a83dcf1103e9d84cbd796adfa71b4f124fa72f2f1166ef543909f3`；复核新增模型、求解器、DP、原生和训练调用均为 0。该独立意见在实际联合归档封存之后产生，单独 Library 保全与 Git 发布；原 3,074,598 B 完整实际证据包及其 SHA 不改写。报告 Library v0 保留封包时原文，v1 仅增加本节。
