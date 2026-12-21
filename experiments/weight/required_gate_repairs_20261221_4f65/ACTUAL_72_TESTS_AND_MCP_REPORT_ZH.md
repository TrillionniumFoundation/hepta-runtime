# HeptaRuntime：72 次针对性测试与生产 MCP 完整回读实测

日期：2026-12-21（America/New_York）。源码提交：`482d393f9ff737e76080cdcb25a6629f0852a3ce`。独立审查者：`/root/pocket4_checkpoint`。本报告只追加证据，不改变已提交的 Rust 源码。

## 已确认的结果

七文件修复对应的针对性验证已经完成：all-features 与 no-default-features 各通过 36 个不同测试，共 72 次执行。新生产模式二进制随后完成 5 个真实 MCP 请求：3 次完整 subject 回读、2 次预期拒绝，并在 stdin EOF 后正常退出。独立审查逐项核对原始日志、nextest 枚举、回执、历史 owner 身份、完整成员清单和逆变更哈希，未重复运行测试或模型。[证据：`independent_review/INDEPENDENT_72_TESTS_AND_MCP_EXECUTION_REVIEW.json`，SHA256 `5a48ab85e7bc09d8173347ef75647b0d7f147e5ea89359c5fec1aaefbc148513`。]

这些结果建立的是所列修复的针对性验证和新二进制只读接口行为。新的完整 Rust 矩阵作业 `1a297b69e13-d253-2e98` 已在同一 1,078 文件快照上启动；本报告只持有启动回执和固定驱动，未收录该作业完整终态。因此这里没有宣布全矩阵、Clippy、release 或模型质量资格。后续完整结果必须另外追加。

## 覆盖缺口及补验

| feature 配置 | 首轮实际命中 | 精确枚举后补验 | 本配置不同测试数 |
|---|---:|---:|---:|
| all-features | 30 PASS | 6 PASS | 36 |
| no-default-features | 30 PASS | 6 PASS | 36 |

最初过滤器写成 `mcp::rea_model::tests::`，实际模块为 `mcp::rea_model::rea_model_tests::`，因此每组最初的 30 个 PASS 没有覆盖 descriptor 模块。独立覆盖更正原件保留，随后只补六项遗漏：先读取 nextest list JSON，逐个匹配应有测试名、确认未忽略，再单线程、零重试运行。两组补验与对应先前 30 项没有交集。合计为 36 个独特名称在两种配置下各执行一次，而非 72 个不同名称。[证据：`independent_review/EXECUTION_COVERAGE_CORRECTION_PENDING_SUPPLEMENT.json` 与 `actual_72/descriptor-mcp-supplement-v1/`。]

六项补验覆盖路径与符号链接拒绝、header-only 与全文件哈希区别、64 KiB hash-prefix future 的内联尺寸限制、continuation 绑定、descriptor/header/full-content 身份检查和响应尺寸拒绝。归档 owner 测试仍带 ignored 标记，不计入这 72 项。新生产 MCP 的五请求实测是独立的接口证据，不能改写该 ignored 测试的执行状态。

## 修复内容与身份边界

`hash_prefix` 跨 await 保存的 64 KiB 数组改为同长度的堆上 Vec，读取范围、哈希分段和返回逻辑保持。新增 future 尺寸测试直接约束内联布局，不把它描述为所有调用栈的证明。codec 只修正把合法数字误作非法的测试夹具，生产解析器没有改变。

完整回读模块改挂到既有 saved-head 子树，外部工具名、请求字段和响应含义保持。原 mutation owner 的八个输入恢复并匹配原始哈希，没有修改历史测试期望来接纳新 owner。另一方面，guard journal、saved-head 与 Q147 KKT 所命名的源码身份发生变化。旧 artifact、journal 与回执继续绑定原始源码；只读回读历史对象不等于在新源码下重新授权旧 mutation journal。[证据：`independent_review/SEVEN_FILE_SUPPLEMENTARY_REVIEW.json`，SHA256 `da8590fa7e670c263e81f7d6233cf4b8a4b30c229dcf0be12dc0966f643d45ef`。]

构建快照共 1,078 文件、23,960,215 字节，manifest SHA256 `465e70a2efcf39ee87f6b3c68130b481a022f70daca11d584385bae4935e9b7c`。七项 Rust 修改与两项已发布的非编译文档/回读驱动更新分别标注。没有提高线程栈限制，也没有通过修改旧 owner source pin 回避错误。

## 新二进制的实际 MCP 行为

保留的二进制为 122,730,080 字节，SHA256 `84a727e0aaba7f75749e8241ecee43ccec3bec1d3e044b319ab288d3c70c92ec`，构建记录 feature 为 `["default", "remote-fs"]`。它在远端由固定 deps 产物复制为只读保留件。本私包保存身份与实际运行回执，不含约 122 MB ELF；独立审查没有声称重新在本地读取该 ELF。[证据：`actual_72/frozen-built-binary-v1/RETENTION.json`、`actual_72/mcp-readback-v2/PROTOCOL_FROZEN.json`、`NATIVE_PROCESS_RECEIPTS.private.json`。]

第一次 MCP 尝试在 binary pin 检查即停止：此前 all-features 构建的可变 `target/debug/hepta-runtime` 路径，在 no-default 补验构建后指向另一产物。复制字节的 SHA 为 `a8c3e17299794cc87936810ad58ba60fd7ab9a95b1599147f2f1707ce301bec1`。失败发生在创建 MCP 客户端之前，因此是 **0 runtime 进程、0 工具请求**。失败与耗时均保留；随后复用已构建、指纹正确的保留产物，在新输出目录验证。

第二次验证实际执行 1 个生产模式 runtime 进程、5 个工具请求。两份历史 artifact 各含两个成员、49 个修改元素；3 次完整回读成功，2 次非法请求按预期拒绝。独立审查重算两份完整成员 manifest SHA、两次内存逆变更的完整原 checkpoint SHA，核对原件与两轮复制件字节、五个历史身份、五份 audit/archive 记录以及正常 EOF。[证据：`actual_72/mcp-readback-v2/RESULT.json` 及同目录私有 subject、审计和 artifact 原件。]

`quality_admitted`、`scope_admitted`、`production_installation` 均为 false。没有创建新 cohort journal，没有 patch/restore 事务，没有模型或训练调用。按已核生产 descriptor 源码与三个成功读回的两个成员，推得六次 parser worker。这是源码与回执推导的次数，没有进程级独立仪器计数，不能称实测 spawn 数量。

## 成本与失败保全

| 阶段 | child CPU 秒 | wall 秒 | 范围 |
|---|---:|---:|---|
| 首尝试格式检查失败 | 4.946678 | 4.947992 | 0 编译、0 测试；原包与回执保留 |
| 第二份快照格式检查 | 5.056469 | 5.058066 | PASS |
| all-features 首轮 30 项（含构建） | 647.028531 | 344.106700 | 后续单独补 6 项 |
| no-default 首轮 30 项（含构建） | 416.037975 | 228.212710 | 后续单独补 6 项 |
| 新生产二进制构建 | 165.925696 | 115.999017 | PASS |
| 两配置 descriptor list/run 四步骤 | 14.562938 | 原件分别记录 | 12 次测试执行，0 重试 |
| 第一次 MCP 身份拒绝 | 0.857123 | 1.282020 | 0 runtime / 0 请求 |
| 第二次实际 MCP | 1.085682 | 3.398799 | 1 runtime / 5 请求 |

第二份快照四步骤 child CPU 合计 1,234.048671 秒，包括格式检查和编译，不能称模型计算。父进程、归档、传输及未终态全矩阵成本没有被假设为零。新 MCP 峰值 RSS 为 138,608 KiB。独立后验审查的 CPU 为 0.045399 秒、wall 为 0.046554 秒；新增 Rust 构建、测试、MCP 和模型调用均为零。

较早两个全矩阵运行保留失败/中断身份：v1 nextest 报告 1,314 PASS、1 个分类断言失败、1 个 SIGTERM、1,620 项未运行；v2 all-features 的 2,937 项为 2,927 PASS、10 FAIL，no-default 在取消时尚未完成，release 未收终态。权威取消回执为 exit −15、非 timeout；保留的 cancel request 未提供发起者身份，本报告不推断是谁取消。旧日志与取消私包原字收入档案，不能被本轮针对性 PASS 覆盖。先前 Clippy 问题也没有从这些针对性结果获得通过资格。

## 档案与复核

原 63 件实测证据包为 323,706 字节，SHA256 `852df185662d1211d0d716434ead4a8c21d2ceb2e7e8b697ba3f0e9bd4de2361`。配套 `HeptaRuntime_72_Targeted_Tests_Production_MCP_20261221_4f65.private.zip` 收入这 63 件原文件和原压缩包、原生进程回执、前置/覆盖更正/后验独立审查与脚本、两份旧取消档案、格式失败保全与固定驱动，并逐文件生成 SHA256 manifest。Git 只追加报告、标量结果、独立审查与校验脚本、两个固定驱动；checkpoint 和逐元素 patch 只在私包。原历史文件未覆盖，ELF 不打包。

发布身份以另存 Git/Library 回执为准。本报告不宣布部署或模型收益改善，没有修改 pocket4 训练、财务恢复准入、交易服务或冻结的模型科学实验。
