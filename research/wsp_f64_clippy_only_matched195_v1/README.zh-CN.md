# 固定 Rust 1.95 的 Clippy 单项校正

状态：源码已封存，远端执行尚未运行。原 v3 的25项真实测试、fmt和operator构建通过；Clippy的30个 E0514失败继续保留。

入口是 UNEXECUTED_REQUEST.json。它只创建新目录 /home/qq/wsp_f64_clippy_only_20261215_5177_v1，使用原11040文件/250180870字节工作区，并在前后核完整原快照、旧RESULTS、旧失败stderr、旧测试和operator二进制。原 target 不复用、不删除。新 TMPDIR/target 均位于任务目录，HOME保持原值。

修复不只依赖PATH：直接执行已实际观察的1.95 cargo-clippy完整路径；显式argv第二项为clippy。所读官方1.95 src/main.rs使用args().skip(2)，从CARGO取Cargo，并从自身current_exe的兄弟路径选clippy-driver。因此绑定的frontend、driver、rustc和Cargo一起进入该次检查。完整源与实际版本输出皆保留。该公开源码说明调用约定，不能代替对机器二进制的可复现构建证明。

唯一编译检查仍为原OPT0/CGU16的 --offline --locked --all-targets --all-features -- -D warnings，不加--fix、不降低门槛、不运行25或旧34测试，不运行Runtime operator/HIA或模型。Cargo check可能执行依赖build script；不将其称为零编译。

资源：单CPU0，Clippy900秒wall/CPU，6GiB每进程AS，owner1080秒加20秒收尾，H1120秒/8GiB；普通文件512MiB，原Runner日志上限保留。入场要求可用内存和磁盘各8GiB，并做本任务1MiB fsync/readback。此检查不证明quota足以完成全部编译；超限失败保留，不清其他文件。

本地仅做2 AST与8绑定/接口检查。首次源码检查尚未核H的stdin字段；最终请求使用原已验证H schema的stdin/cwd/nice，前一收据留档。远端任何UNKNOWN只观察原身份。成功也只新增Clippy单项资格，不把它改称生产注册或端到端模型收益。
