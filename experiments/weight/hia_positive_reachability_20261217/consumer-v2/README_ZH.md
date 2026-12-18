# 原生 HIA support consumer：已完成构建与实际 MCP 资格

2026-12-18。本次把此前尚未编译的 `weight_cohort_reachability` consumer 接到真实
Rust MCP 二进制，并完成固定 HIA 内核调用和原 cohort owner 的精确恢复。限定资格
已通过；没有新增模型质量样本，没有运行 Actor，也没有切换当前在线服务。

## 实际结果

| 阶段 | 实际结果 | 范围 |
| --- | --- | --- |
| 主程序构建 | Rust 1.95.0、offline/locked、all-features，exit 0 | 研究 profile，非完整 release 门 |
| all-features 聚焦测试 | 10/10 passed；2821 项被过滤 | 七个 consumer 边界测试、三个配置身份测试 |
| no-default-features 聚焦测试 | 相同十项 10/10 passed；2806 项被过滤 | 不是二十个不同测试 |
| 真实 stdio | 四会话、十三次工具调用，全部符合冻结协议 | 原 driver 用时 3.4726 秒 |
| HIA 正支持 | 一次有效图，bitset 与此前保存结果完全相同 | 原 A3 的 `old_00__independent`，没有新增策略图 |
| HIA 拒绝 | 一次实际 native 图拒绝，输出完整保持未写 | 只翻转图 magic 的第一位并重新绑定图 SHA |
| 绑定和配置拒绝 | 八个实际错误响应逐项匹配 | 错模型、图 SHA、调用者选 kernel、profile assertion、objective，以及 disabled/bad-profile/bad-kernel |
| 原 owner 恢复 | 恢复完整 17,592 字节父 checkpoint，四 tensor 检查和 MCP 全字节读取通过 | 在独立 state 中导入既有不可变 A3 artifact；原输入保持不变 |
| stdio 关闭 | 四个进程均 stdin EOF、exit 0、reader joined | 没有使用 signal fallback；不扩张为 SIGTERM 资格 |

实际构建二进制为 92,428,280 字节，SHA-256：
`a940be91c5d8de5a1614ddff92d3796d0ed0343c92b0961b860303fa93ad1ec4`。

有效 support 输出 SHA-256 为
`ad081eaa20fc0eee9abac803e610f06f35f8812d26915138b4674c580711522d`。
恢复结果的完整 SHA-256 为
`4fb6dc02dfd1ed5f6c7622efbe61d0d7650dd195fa3d0a356a12c482eb14e429`；
候选原始 SHA-256 为
`932b1783c795956621097a09a788be905522062d5b2371586381810e034eeac2`。

两次 support FFI 路径均有实际原生返回回执。一次 F32 owner restore 调用是依据
已执行控制流推断的次数，未另设外部调用计数器；结果没有把它包装成独立 profiler
观测。`new_actor_calls`、`new_value_dp_calls`、`new_quality_samples`、
`new_statistical_slots` 和 `new_patch_operations` 均为零。

## 精确来源与验证文件

来源基线为 `1edcd805593af597815fd8c7de8fa99fc0e19cc5`，它已经合并当时 main。
实际编译时的本地源码冻结为 `d1ce5654aea28be276df45cf8f3674c9c7e1fe6c`。
669 个编译输入的完整 manifest SHA-256 为
`6d2f6c16e82407aff4e366777b3b3b6e668d4845abbc9cf4ed04cd2de9bf3e01`。
相对上述 Git 基线，只有三个 Rust 文件经过格式化；恢复时从原 desktop 文件逐字节
取回，而非再次格式化。所有 669 个文件都重新与已测 manifest 核对了长度和 SHA。

`BUILD_CONTROLLER_ACCEPTANCE.json` 关联原 build job、完整 controller 输出、远端
`build-v2/BUILD_RESULT.json` 和两份 nextest 日志。每份日志各有十个唯一 PASS，
测试名称集合相同。原 build job 是 `1a287ec518c-774e-4881`，它有确定的 succeeded、
exit 0、完整持久输出和 confirmed terminal publication。第二轮构建驱动用时
487.49 秒，其中主程序复用已完成缓存 1.07 秒、两个测试编译及执行阶段分别为
232.94 秒和 243.34 秒。

`STDIO_CONTROLLER_ACCEPTANCE.json` 将本轮实际二进制、冻结协议、原生回执、八个
实际拒绝响应、四会话 EOF 记录和确定的 controller 终态绑定起来。stdio job 为
`1a2880ac77f-774e-4905`，实际终态同样为 succeeded、exit 0、完整持久输出，未超时。
`qualification-v1/RESULT.json` 的原文件 SHA-256 是
`cec532bc65f031ba85c49b9a94b1638457bc911d5755eb1eda1e2b37cce0c560`。

## 保留的失败与恢复历史

第一轮 `cargo build` 实际成功，耗时 494.65 秒；随后资格驱动误把 Cargo 的正常
硬链接输出当作必须单链接的安装文件，复制前断言失败，测试没有启动。该失败的
原 job 为 `1a287e03f89-774e-4822`，exit 241、完整输出、未超时。其原失败结果和
controller 状态保留，没有改写成成功。

`build_after_link_fix.py` 只在两处读取 Cargo `target/debug/hepta-runtime` 时允许
多个硬链接。源码、协议、旧安装文件和新复制的安装文件仍要求单链接；读取前后的
inode、大小、时间、链接数保持一致，并核对内容 SHA。实际 Cargo 输出链接数为二，
独立 mode 0500 复制文件的链接数为一。新结果写入 `build-v2`，未覆盖失败的
`build-v1`。该变化另有只读代理复核，未增加模型或 HIA 测试调用。

最初的 stdio 提交和两个只读回收请求出现 MCP timeout，没有返回 job ID。这些
错误原样保留。控制通道恢复后，以完全相同原 key
`wsp6016-native-consumer-stdio-ec6361eb-20261218-v1` 和逐字段相同请求对账，才取得
上述持久 job；返回 `reused=false`。这不是旧 job 已复用的证明，也不把先前未知
状态改写成“从未执行”。原意图保持不变，准备文件和 qualification 目录排他创建，
随后只读取该唯一已知 job 的终态；没有更换协议或重新执行已完成实验。

会话重连期间，原 scratch 工作树消失。此前未发布的本地 head 是
`62a4661dd6c85fe17fee3ed578a61dbfc4cbc394`，其 tree 曾记录为
`9e4688df99b71b9e188f3e2b2b40460cf6ff4caf`。本目录由保留的工具回执、原 desktop
研究目录和已发布基线重建。恢复没有重新编译、测试或训练；本次发布采用新 commit，
不伪造原 commit/tree。`SOURCE_RECOVERY_VERIFICATION.json` 明确区分完整已测编译
输入的恢复与旧本地提交中非编译文档的未完全恢复。

## 对 Weight-Space Programming 的具体作用

直接修改权重会改变策略可达状态。只检查 parent 的支持集可能遗漏候选新到达的
状态；当前 consumer 让 Agent 通过实际 MCP 路径，对固定候选 artifact 调用 HIA
正支持闭包内核。它绑定完整模型 SHA、原 cohort 的 code/data/objective/tensor-map/
dependency 身份，并在 native 调用前后完整读取同一 artifact。调用者不能选择
任意 kernel 路径或 backend，固定 operator profile、内核 SHA、借用 ABI、输入输出
guard、拒绝时未写行为都参与检查。

这项工具只证明所提供策略图的支持集。返回明确保留
`actions_provenance=caller_supplied_not_actor_verified`：模型 SHA 和图 SHA 同时
匹配，不能证明这些动作由该模型生成。它没有重新执行 Actor，没有认证环境定律，
没有验证概率归一，也没有计算 Bellman 值或 NDU。`model_admission` 和
`production_eligible` 均为 false。因此这次闭合的是原生 consumer 的构建、实际接线
和既有 owner 恢复资格，不能据此宣布模型质量提升或全自动模型准入完成。

已有 F32 参数字编辑、cohort owner、正支持内核与本次 MCP 接线可以组合使用。
当前完整浮点规划、模型前向适配和任务评估仍包含 Rust/Python；HIA 的原生 binary64
解析/打印与整数图内核，不等于通用 F32/F64 优化器。后续仍须完成模型到动作/图的
真实绑定、完整价值比较和适应性研究统计门、完整发布门与已安装服务资格。本次没有
改动在线 MCP 服务或生产模型指针。

## 公开材料边界

公开包包含源码、固定协议、真实构建/测试日志、controller 回执、实际工具 schema、
拒绝响应和经过说明的结果摘要。完整 checkpoint、私有图和请求里的数据体均未纳入。
`NATIVE_SUPPORT_RECEIPTS_PUBLIC.json` 只移除了 bitset 字节，保留原 bitset SHA、
原 native receipt 文件 SHA 和明确转换说明；八个错误响应保留实际返回文本，但不
发布各自重复携带的图输入。原始私有记录仍在原 desktop 独立研究目录。
