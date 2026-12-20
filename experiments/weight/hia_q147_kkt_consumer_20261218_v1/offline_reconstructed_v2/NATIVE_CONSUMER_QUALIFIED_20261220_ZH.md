# Q147 KKT 原生消费、编辑与逆变换：实际资格记录

日期：2026-12-20（America/New_York）。本记录覆盖 HeptaRuntime 的冻结 Q147 内层数学证书消费和现有权重工件工作流。实际 MCP 续验通过，原失败会话保留。历史 D 的 planning、quality、production 三个门均仍为 false；本次没有生成新质量数字，也没有执行 Actor、DP 或训练。

## 1. 已解决的工程阻塞

原生数学核已有 59/59 资格（54 个控制及 5 个原始正例）。此前缺的是从真实 MCP 入口将 owner、工件创建请求、模型代际、数学 problem、witness、实现和 ELF 资格绑定起来，再衔接原编辑器与逆变换。

现已使用真实 stdio MCP 子进程完成该链路。新增入口为 `weight_cohort_q147_kkt_verify`。它消费既有冻结 Q147 的五个 wire 与预期输出，不生成新的证明输入、不在宿主执行另一套 KKT oracle，也不选择新的参数。成功证书仅属于其精确绑定的 candidate generation。

原入口第一次尝试暴露了请求审计名称字母表缺陷：合法工具名中的 ASCII 数字 147 被旧 `valid_tool` 拒绝，第三个工具请求在派发前返回 request audit unavailable。原会话真实完成 2 次 F32 patch、0 次 KKT，退出码 1。修复仅在规范名称字母表中增加 ASCII 数字，非空、最长 64、owner、请求归属及损坏拒绝规则均保持原合同。完整审计继续启用。

两个新增回归实际通过：真实数字工具名可受理、完成、同 owner 读取且跨 owner 拒绝；六类非法名字在创建任何审计文件前拒绝。原来的 5 个测试和 59 次原生资格没有重跑。

## 2. 实际续验与拒绝分支

唯一续验 key 为 `wsp601614-kkt-consumer-stdio-continuation-audit-fix-20261220-v1`。它继承原失败会话的 15 个状态文件及原 2 次编辑回执，使用原 request identity protocol 命名空间，不另造 key 重做整个实验。

| 原计划工具序号 | 本次步骤 | 实际结果 |
|---|---|---|
| 3 | 错误数学 problem | 在证明 journal 建立前拒绝 |
| 4 | 错误 candidate 创建请求 ID | 记录请求后、started/native 前拒绝 |
| 5 | 完整五调用证明 | 5 次 KKT 全部返回 0；输入、输出、canary、MXCSR 检查通过 |
| 6 | 成功结果的同 key 重放 | 结果完全相同，新增 KKT 为 0 |
| 7 | 同 key 改变预算内容 | 拒绝内容漂移 |
| 8 | 固定 D 的 generation 2 | 原 F32 编辑器产生另一不可变代际；与 generation 1 全字节相同 |
| 9 | 预算 4 不足以覆盖完整五调用 | KKT 为 0；原逆变换 owner 执行一次并完整恢复 BP4 |
| 10 | 预算失败与逆变换的同 key 重放 | 原结果重放，无第二次逆变换 |
| 11 | 成功 key 借用其他 candidate generation | 拒绝代际替换 |

本次为 9 个工具调用、11 个 JSON-RPC 请求、5 次 KKT 和 2 次 F32 patch。与原失败会话合并为 12 次实际工具尝试、16 个 RPC、5 次 KKT、4 次 patch。7 次 parser 数是成功控制流推断，其中继承 3、本次 4；没有把它写成独立原生计数器测量。

MCP 通过关闭 stdin 正常 EOF 退出，退出码 0，无信号兜底，reader 已 join。本次没有故障注入，不能把正常重放与逆变换结果写成 crash recovery 已验证。

## 3. 数学证书与全模型字节

冻结证明覆盖 147 个变量、3,423 行不等式、294 个 box 检查、147 个 RN32 检查、1,138 个固定终端检查、4 个乘子非负与活跃等式检查。五个原始 wire 的行数为 4、1,024、1,024、1,024、351；预期输出逐 SHA 匹配原资格证据。它证明的是固定连续内层 KKT 与该解到候选 F32 的精确舍入关系。

所有 4 个不可变模型均比较完整 17,592 字节。BP4 anchor 与逆变换结果逐字节相等，两个 D generation 也逐字节相等。BP4 的 SHA-256 是 `1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134`；D 为 `6c97919fcac25af82e61691c05e66ad2fa4dd101cedfcb6c63c0066a51ae9d95`。原父工件及生产 incumbent 均未修改。

owner 和 journal 库从原 15 文件增加到实际 62 文件，全部记录已保存。budget4 分支存在失败与恢复回执，但不存在部分 KKT started/returned；“0 次 KKT”不等于“会话没有原生工作”，因为它确实执行了原 F32 逆变换。

## 4. 源码、二进制与可复核绑定

本次集成把 11 个已审阅、已构建并实际运行的文件放入根 `src/`。其余 673 个构建输入原已相同，合成的 684 个输入共 18,023,341 字节。全部文件的 SHA-256 与 Git blob SHA-1 映射在 `source_integration_20261220/SOURCE_GIT_MAP_00.json` 至 `05.json`，源清单 SHA-256 为 `81f5a1f852cedf261f10021c50ead1a8a22d767cbceeaa903645b3746970e84c`。11 项均复用已有实验快照的同一 Git blob，不重新格式化或悄悄更改内容。

外部 ACT 实验提交 `e30f7e51ae8a5a0dde387919268663aa57beb89d` 的 26 个文件作为父提交保留，与这 684 个输入无重叠。最终发布使用非 force、带 expected SHA 的 CAS。Git 中的完整输入字节等同已验证隔离源码；没有声称以最终 Git commit 元数据重建出另一个位同二进制，也不构成整个工具链与操作系统镜像的真实性证明。

关键 pins：

| 对象 | 字节 | SHA-256 |
|---|---:|---|
| 实际审计修复后 MCP binary | 94,763,328 | b2eacdf7e84af91e89ce0e393fa292f79a811539d64bfa760263a50f884e4351 |
| 实际新 build result | 3,725 | 255d00a20989aabb0df290f9943b3f2927c955c2bd1f2afa77e0c74b48b67215 |
| 续验 driver | 41,373 | 83f13aa4d410d211ddb59e294a6014d9dccc284866326c6f2e3e0c5449e85ce5 |
| 续验 protocol | 15,104 | a2f696e00cd6b1ee37a6e80bd9983464107a7035b1f5f20b711cfbea2ea653fe |
| 实际续验 result | 5,062 | b08589ef80e99e8efe03e89c420fbcba89b8e3f529e9898beb76a756d2d03a75 |
| 成功 KKT certificate | 4,285 | 9343746e2f02959e8eb29275c69773d69ef0fccdb863012c06b417e5b0881795 |
| 原失败会话 result | 2,193 | 24210cf6a11bb724fbc49bd5e4bf00c4c61d4baa7aa4be945265bcb73bbf137d |
| 原 KKT ELF | 113,528 | 3fdc504e768b2ecad5392b72f992da973488ee82605c6d92ab08777739629d2c |

原七文件 implementation commitment `4f92111e4d5a6a011ac833934a22c902231d13de774a1845018fc6cd8916f19e` 与全 684 文件构建闭包是不同范围；本次审计名称修复不在前者中，因此它另由完整源清单和实际 binary 绑定，不能拿七文件 commitment 代替全构建来源。

## 5. 实际成本与失败保留

| 步骤 | 实际内容 | wall 秒 | 实测 cgroup CPU 秒 | 实测 cgroup memory.peak 字节 |
|---|---|---:|---:|---:|
| 原消费者构建 | 1 main + 原 5 metadata tests | 1127.008607992 | 911.516500 | 6,409,666,560 |
| 原 MCP | 第 3 工具在 audit 派发前失败 | 6.85820667585358 | 以原 CGROUP 文件为准 | 以原 CGROUP 文件为准 |
| 审计修复源准备 | 684 复制、仅 2 源变化、1 formatter | 5.827492347 | 2.263306 | 95,215,616 |
| 审计修复构建 | 1 main + 2 新 audit tests | 588.7591676269658 | 884.038864 | 6,535,467,008 |
| 本次续验 | 9 tools / 11 RPC | 12.246693647932261 | 5.832580 | 462,442,496 |
| 最终证据打包 | 只读原文件与写 archive | 2.2552009257487953 | 未测；parent CPU 1.714038797 | 未测 |

新 build 的 main 阶段 324.19279363099486 秒，nextest 阶段 250.40610592998564 秒；实际两测试运行分别约 0.012 与 0.200 秒，其余 2,851 跳过。本次续验的 parent CPU 1.886480804 秒不是 cgroup 总 CPU。systemd 终态显示的 12.0M 不等于实测 memory.peak 462,442,496 字节。

历史原 source-copy 在 95 秒 SIGALRM 后仅完成 532 文件、0 formatter，随后同根对账只补 146 缺口并消耗尚未使用的一次 formatter；原失败成本与 CPU 不可得事实保留。历史丢失的 9,510 字节协议没有伪造恢复，v2 是明确的准备路径重建。旧 installed binary 的缺失也没有写成恢复成功。

最终 archive 首次启动响应超时后，仅用同 idempotency key 对账取得 reused=true 和成功终态，没有重做打包或任何科学调用。下载一个页的 SSH 255 是只读传输错误，原同版本页最终成功读取，不改变实验结果或执行次数。

## 6. 证据保存与边界

完整私有证据文件：
`HeptaRuntime_Q147_KKT_MCP_Consumer_Qualified_20261220.private.zip`

Library ID：
`libfile_fde3_f-b89f760a58248191a28bac63fddb5dc8_8da960a3c0b48191a74898256d846263`

压缩文件 890,906 字节，SHA-256 `77f3d3b2b25450aa616901b8c881cac51753ea6fd623a54d7ca5b2a2f5bd3c87`。132 个 ZIP 成员中 131 个实际文件逐 bytes/SHA 校验，未压缩文件总计 6,744,569 字节。包含旧失败与新续验的完整 JSON-RPC、四个模型、62 owner/journal 文件、原小 ELF、源码/协议/请求和构建来源。两个约 94.7 MB 的 MCP binary 保留于 desktop，并以完整字节 hash 绑定，未塞入此 zip。

原 59 次资格、五 wire 与原输出在独立的 4,340,152 字节 Library archive 保存，本次没有重跑。原失败会话的 363,810 字节独立 archive 也继续保留。三者的 ID、bytes、SHA 在 `final_evidence_20261220/ARCHIVE_AND_LIBRARY_RECEIPT.json`。stdio 证据范围是 driver 捕获的 UTF-8 行及 JSON-RPC；没有声称恢复从未捕获的 OS 原始字节流。

根源码和本目录中的公开资格记录足以复核本次工程结果；含模型参数的 CALL 与 safetensors 保存在上述私有 Library 工件。正常源集成没有改变已资格核、重新生成数学 witness、重新训练或部署生产模型。

## 7. 对更广泛 Weight-Space Programming 的含义

此工作闭合的是“冻结数学证书 → 真实 owner 绑定的 MCP 消费 → 同代际选择 → 失败逆变换 → 幂等重放”的原生执行环节。它为后续 Agent 规划结果提供严格的消费与撤销接口，但还不是自动理解任意网络电路或全局最优权重搜索器。

后续若改变状态表示、First-Passage/Reset、Belief、终端共同分量、Continuation Q 或 NDU 合同，必须有对应的新问题版本和实际质量验证。尤其新的 86 维单隐藏单元合同不能借用本 Q147 的 ABI 或证书。所有训练对照、完整 Actor/NDU 质量及生产准入仍由各自实验结果决定；本次连续内层最优性不会自动提升这些门。
