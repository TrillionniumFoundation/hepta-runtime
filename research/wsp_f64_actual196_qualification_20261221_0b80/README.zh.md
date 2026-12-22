# HeptaRuntime：F64 权重编辑与真实 196 参数事务验证

日期：2026-12-21，America/New_York。本文记录已完成事件。

## 1. 结果

HeptaRuntime 的原生单张量 safetensors 补丁和逆向恢复已支持有限 F64 元素。真实 Hepta Neuron 研究头的 192 个 W2 参数和 4 个 b2 参数，通过发布构建的 MCP 工具完成了编辑、逐字节验证、质量拒绝与逆向恢复。最终隔离活动文件与父版本完全一致，旧会话快照保持不变。

两套要求的完整 Rust 测试、编译与 lint、发布构建及 11 项发布检查均已通过。真实事务没有新增模型前向、Actor、DP、拟合或 HIA evaluate，没有修改生产服务或生产模型。

工程验收通过；同一候选的模型质量仍未通过。已保存的 305 世界评价显示，联合直接编辑的平均收益低于 E6，调用量增加，因此流程拒绝候选。编辑器正确执行与模型质量改善分别记账。

## 2. 字节与数值契约

每个 F64 元素用 16 个十六进制字符表示原始 8 字节小端存储。编辑路径不经过 JSON 浮点数或 F32，不执行隐含量化。完整文件身份、张量描述符、元素范围、原字节匹配与有限性必须全部通过。

实现保留正负零、次正规数和有限极值原字节，拒绝 NaN、无穷、错误宽度、越界和重复索引。一次调用只编辑一个张量，最多 1024 个位置。恢复使用原生工件清单中的逆字节，重新生成文件并验证完整父文件身份。

独立多张量 cohort 与基于 F32 表示的范数仍保留原 dtype 范围，F64 拒绝已有测试。补丁回执的 production_eligible、behavior_evaluated 仍为 false。REA 兼容台账只更新本次源码投影；原参考真实性仍标为 NOT_REVERIFIED。

## 3. 真实参数来源与新文件头

源实验是 hepta-private-ci 的[完整 196 参数比较](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/ee71992b317f7af6de27b6fd554d91e5303804c3/research/wsp_ownc_head196_comparison_20261221_0b80)：305 个已暴露世界、134211 个状态，三种直接编辑和四种投影梯度预算。本事务使用已封存的父参数和 direct_joint196 参数。

| 文件 | 字节数 | SHA256 |
| --- | ---: | --- |
| 原科学父文件 | 1968 | 05ba53e319dc0bec062edb0dd69738d6717a3ff67f7a13823635428c14cb222b |
| 原科学联合候选 | 1968 | c1a287f663206dd3a59cafaef04d9b9b9347946e72d238542bdd3795087a4f4c |
| 本次 v2 父视图 | 2040 | 258d171e9ffbf5cae9101182e9bbebffdc4ece72b703d031edcdc0dc02a4afba |
| W2 中间文件 | 2040 | fa636e4169d892b425c77917c8ddc8faa97a977dfdfae5837055a421095d9f1a |
| 本次 v2 完整候选 | 2040 | e272f96d359615107e6560918219338450ffa4d84b073bfcc536f91fcc2a5ed0 |

原参数区从偏移 400 开始。本次为明确来源，将元数据 theta49 身份改为 source_theta49_sha；新文件头填充后，参数区从 472 开始。参数载荷保持原字，全部 196 个参数实际改变。

此前本地 v1 完整文件头与 axis binding 未恢复，v1 原生事务未启动。这是独立 v2 派生视图，不将新哈希冒充旧哈希。档案包含原科学文件、参数载荷、新视图及完整派生说明。

原 196 组字与范围参数的 HIA 验证另见[实际参数准入](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/d86b215ad0e9cec57938f11330b9337a2bf45e80/research/wsp_hia_actual196_admission_20261221_0b80)：784 次原生和 784 次 VM 调用。其证明范围是两个有界内核，不覆盖整个 Rust/Python 事务或模型。

## 4. 实际 MCP 事务

冻结协议 SHA256：d03c11a3ea8b68261ca7b44b992251dd56dff32831e01105c0eb8445fea4c5a7。唯一 job：1a29b219ce4-d253-6aa3。持久化终态 succeeded、exit 0，完整输出，无超时、取消或自动重试。

| 工具 | 请求数 | 用途 |
| --- | ---: | --- |
| rea_inspect_model | 2 | 父与候选描述符 |
| rea_read_model | 4 | 两文件的 W2、b2 |
| rea_model_session_open | 1 | 父版本快照 |
| rea_model_session_query | 1 | 会话目录 |
| rea_model_session_read | 2 | 编辑前后完整快照 |
| weight_artifact_patch | 2 | 192 个 W2 字、4 个 b2 字 |
| weight_artifact_restore | 2 | 逆向恢复 b2、W2 |
| 合计 | 14 | 全部请求和回应保留 |

顺序为：

1. 核对二进制、10 个源码文件、配置、协议与原参数身份，打开父快照。
2. 原生生成 W2 补丁工件，验证完整字节；隔离主机将其作为第二张量的输入。
3. 原生生成完整候选，确认参数载荷与原科学联合候选一致。
4. 读回父快照，确认两次补丁未改变快照。
5. 隔离活动 generation 由 0 到 1；用身份固定的已有科学评价判断质量。
6. 拒绝候选；原生逆补丁先恢复中间版本，再恢复父版本；generation 由 1 到 2。
7. 核对最终父字节、配置与源码未变；MCP 子进程正常退出，读取线程结束，无强制关闭。

工件发布由原生 Rust 完成。两张量间的衔接、活动 generation 与质量门由隔离 Python 主机编排，采用单写者预期字节检查。这里没有证明跨张量原子提交，主机质量门也不是 Runtime 服务端内建的完整 NDU 门。

## 5. 质量拒绝及其条件目标

已有科学评价 RESULT 为 3901815 字节，SHA256 d84b30de76b31281cf5e3bec713f77d425230b6468c77f67eb0d4172d95ad037。质量门检查其精确有理数符号，下面为小数显示：

| 305 世界等权平均 | own learned law | independent law |
| --- | ---: | ---: |
| 联合候选相对 E6 收益变化 | -0.04396126096 | -0.03477167246 |
| 相对 E6 调用量变化 | +0.91379085265 | +0.91263717070 |

本次没有重新生成这些结果；前向、Actor、DP、拟合、优化器、新 HIA evaluate 均为 0。

对条件目标 J = E[V] - κ E[calls] - edit_cost / reuse，若 κ≥0、edit_cost≥0、reuse>0，则收益下降且调用量增加意味着候选不能胜过父策略。这只适用于该明确的仿射均值目标。生产 NDU 的风险权重、外部价格、机会成本与完整 ObjectiveSpec 仍需独立登记和检验。

## 6. 源码与发布构建身份

远端基线是 7771c16975141de0769036582182255dce990163，基树 f450d291b84eaa3ee8a1b910e9c333479e7c5c35。隔离 checkout 重建同一基树，本地提交元数据独立生成。

| 项目 | 身份 |
| --- | --- |
| 本地验证提交 | 3c9ee04059f2e9b5f7258b9f1ed7fa6e80e8283d |
| 验证源码树 | 0239a5b8aacf88df4aad5a074962e19b7486b4a6 |
| 发布二进制字节数 | 27724608 |
| 发布二进制 SHA256 | de2ac85fd52b4d5dd455451cc5f43a65a5652b37014e6220d78a13e7580ef9a6 |
| 两套完整测试合并回执 SHA256 | d6b50807ce350dc3496f99d5dee2ca7948ef7d8bcc7f7802ed41eb66feca8e91 |

远端发布提交使用真实远端 parent，并新增证据，因此提交 SHA 和完整树 SHA 与隔离验证提交不同。10 个修改的源码、文档、台账文件按测试封存值发布并逐字读回。重新从发布提交编译会改变内嵌提交身份，不能要求完整二进制哈希等于本次隔离构建。

## 7. 已完成验证

| 检查 | 结果 |
| --- | --- |
| fmt --check、REA check-mapping | 通过 |
| all-features 和 no-default 的 check / clippy -D warnings | 四条均通过 |
| all-features 完整 nextest | 2971 通过、46 跳过、0 失败 |
| no-default 完整 nextest | 2926 通过、34 跳过、0 失败 |
| Python 集成与守卫 | 原 30 项 28 项先过；映射、registry 修复后过；Mac 81 项在支持的临时目录过 |
| release --bins --examples | 通过 |
| 发布检查 | 11 项均符合各自预期 |
| 真实 196 参数事务 | 编辑、拒绝、恢复、清理通过 |

完整测试使用 all-targets、locked、test-threads 1、retries 0、no-fail-fast。跳过项不计入通过数。all-features 来自 v4 第一条命令 exit 0；v4 外层 job 因第二条 no-default 遇环境问题而为 failed。最终 no-default 来自 v7 的完整运行。合并记录是相同源码下两条完整成功命令，不是过滤失败用例后的合集。

发布检查包括原仓库 JavaScript 取消与同 owner 恢复、stderr 背压 trace-off/on、Wasm 预览与 syscall 拒绝、截断 ELF 拒绝、ZIP 和未签名 APK 结构预览，以及截断、重复成员、错误长度、局部 CRC 不一致的结构拒绝。拒绝例的预期 exit 1 是通过条件。APK 检查仅涉及容器结构。

## 8. 失败与修复记录

首次全套包含台账未更新和临时目录问题。后续精确更新源投影，但仍遇 Unix socket 路径长度及 /tmp inode 耗尽。只迁移本任务拥有、停止使用的缓存和工件，逐文件验证后清理旧重复副本；源码和断言没有因此放宽。

v5 private namespace 缺最小 /dev，测试入口前 EACCES；v6 补设备后出现 user namespace 的 UID/proc-fd 差异。两次完整失败保留。v7 在普通 namespace、足够临时空间和相同源码上完成全部 no-default 测试。没有删除失败测试或改写旧失败。

## 9. 成本口径

| 事件 | 时间 |
| --- | ---: |
| all-features 测试命令 wall | 406.981997762 s |
| 最终 no-default 测试命令 wall | 389.632425755 s |
| 发布构建 wall | 445.790343542 s |
| 构建子进程 user / system CPU | 426.986366 / 18.1305 s |
| 11 项发布检查记录 wall | 0.550793701 s |
| 实际事务 wall | 0.286557076 s |
| 事务 Python 编排进程 CPU | 0.041006130 s |

编排 CPU 不是整个进程树 CPU。失败运行、依赖与编译、代理推理和研究成本没有包含在成功事务的 0.287 秒中，不能据此宣称完整研究成本。原科学比较的质量与训练成本来自其原记录。

## 10. 完整档案和剩余目标

Hepta_Runtime_F64_Actual196_Qualification_20261221_0b80.private.zip 包含 299 个成员，1488718 字节，SHA256 620d49639bb3e5a863cab05552384e4e444b7da4a6d4da0b800fe63e6684241c。全部成员通过本地独立读回、长度与 SHA256 核对。

ARCHIVE_INDEX 索引源码快照、协议、原 MCP 对话、候选与恢复参数、发布检查及原失败日志。27 MB 二进制保留在 ROG，档案保存其身份、源码与构建方法。

已闭合的是 F64 工件能力与真实参数事务可靠性。继续推进的原目标是解释并修复真实头的负端到端收益、检验风险和成本约束下的候选、登记完整生产 NDU、扩大 HIA 对模型和事务的覆盖，并在新数据上检验收益和保留能力。字节级验收通过不能代替这些研究结论。

