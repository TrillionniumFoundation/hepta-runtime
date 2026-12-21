# WSP 运行时七文件修复与独立验证

基线：`c6cefc305ee2255522d67ebf297d83c9c4f84e4f`。本提交记录七个 Rust 文件的修复候选及新验证协议；实际编译、测试和新二进制回读结果另行提交。旧执行结果保留原身份。

## 已观察的问题

原 required-gates-v2 的 all-features nextest 完成 2,937 项：2,927 pass、10 fail，另有 47 skipped。六项明确出现栈溢出，两项 journal 子进程退出失败；其余两项分别为 codec 测试样例与 gzip owner 源码身份不匹配。

no-default 的 check 已通过，Clippy 仍报告五项既有问题。no-default nextest 在外部取消时运行 1,089/2,892 项：1,088 pass、一项 SIGTERM、35 skipped、1,803 未运行。job `1a297524602-d253-29a1` 的权威回执为 cancelled、exit -15、非 timeout；根任务没有发出取消请求。保留目录中的清理记录关联这个 job 并说明生成文件已清理，回执未提供取消发起者身份。release 没有完成记录。

完整原日志已保存为 81,852 B 的 `required-gates-v2-interrupted-evidence.private.tar.xz`，SHA256 `659ce8dc2ee147835893f8051d07da6743e4230b278e0f9d12047f949a742d86`，21 个成员。

## 七文件修复

1. `rea_model.rs` 把 `hash_prefix` 在 await 两侧持有的 64 KiB 数组改为同长度的堆上 Vec。读取、哈希分段与返回逻辑保持。它改变新 journal 的实现身份。
2. `rea_model_tests.rs` 新增不构造、不 poll future 的类型尺寸约束，限制 hash-prefix future 的内联尺寸不超过 4 KiB。该测试检查布局，线程总栈安全仍依赖实际 guard/journal 测试。
3. `request_archive_codec_tests.rs` 按现有生产语法明确接受数字，使用斜杠作为非法 tool 名字符；生产 parser 保持。
4. `weight_artifact_cohort.rs` 移出只读 evaluation 模块声明，恢复历史 mutation owner 的原始源字节。
5. `weight_saved_head.rs` 在既有 saved-head 子树挂载这个只读模块。
6. `weight_artifact_evaluation.rs` 更新模块相对路径；MCP 请求、完整读取、上限、owner 校验和返回行为保持。
7. `server.rs` 路由到新内部 Rust 模块路径。外部工具名和 wire schema 保持。

原五文件静态独立审查保留于 `SOURCE_REPAIR_DRAFT.json` 对应的历史快照。最终源码包含随后新增的两个堆缓冲相关文件，以及 rustfmt 要求的两处纯排版变化。新的 `REPAIR_SOURCE_MANIFEST.json` 绑定当前字节；不能用旧五文件 manifest 声称当前每个文件字节相同。

## 身份影响

原 gzip mutation owner 的八个输入及测试中的历史期望哈希保持；`weight_artifact_cohort.rs` 恢复为 SHA256 `638ef4bbfad384cf11dad21030fd01736922c83fc4d0b7495523d00dd2f8cdd7`。这不意味着所有下游实现身份保持：saved-head、Q147 KKT 和 guard journal 的源身份发生变化。旧 journal 和旧 native/MCP 回执继续绑定各自原源码，新二进制需要独立验证。

## 新验证范围

`run_targeted_repair_validation.py` 在新 source/target 目录验证 1,078 个固定构建/测试/fixture 文件。相对旧 v2 快照，包含七个 Rust 修复，以及此前已发布的两项非编译文档/回读驱动更新。源码逐项核验，输出目录只创建一次，不改变旧 v1/v2 源码和日志。

环境固定 Rust 1.95.0、nextest 0.9.137，最多两个 CPU、10 GiB 内存，offline/locked。不增加 `RUST_MIN_STACK`。先通过格式检查，再分别以 all-features 与 no-default-features 对完整受影响模块运行隔离 nextest，单线程、零重试、no-fail-fast。两组均成功后构建新的只读 MCP 验证二进制。

首个新准备尝试只执行了格式检查，4.947992 秒 wall / 4.946678 秒 child CPU；它指出 assert 和嵌套类型需按 rustfmt 换行，随后停止，编译/测试/模型执行均为零。其完整源包和回执已私下保留。第二份快照仅补这两处排版并采用新的输出目录与 job key。

第二份快照的格式检查已经 PASS：5.058066 秒 wall / 5.056469 秒 child CPU。job `1a297960d99-d253-2d4c` 的受影响模块测试与新二进制阶段结果尚未收齐。

这组验证的结果范围是受影响模块；完整矩阵、Clippy、release 和实际新二进制回读各自记录。科学模型调用、训练、实际 checkpoint 修改和服务变更均不由这个驱动执行。
