# X230 新构建驱动：完整复审稿

本稿只准备源码和协议，**尚未执行 Cargo、编译、测试或新二进制**。原 X230 输入续接已成功，构建仍 `execution_authorized=false`、`cleanup_authorized=false`。

## 身份与恢复事实

先前本地 `/tmp` 中 24,746 B 的驱动（SHA `42b7bf5fd0c8dff056b1172521f60b6cad0b075ad89efdc77f775a78f5c55853`）在环境重置后丢失，未声称找回原字节。新稿明确使用新的源码身份，并需完整复审。`reconstruct_source.py` 从远端原字恢复的 ROG v3 驱动（17,913 B，SHA `4570caea6b625441d5074191b9eee8a4aac7982f5e17940ddf995ab97763ed20`）提取已有受界工具函数，再组装明确的 X230 输入、资源和 main。此生成器仅 AST/文本操作，没有导入目标驱动。

`need`、`sha`、`stop`、原 SID/PGID 观测函数原字复用；file_pin 只增加已完成读计账，child_limits 改为已审 X230 资源，临时目标库存/清理维持逐目录有界、不跟 symlink、静止观测后才删除的结构，并使用 X230 的字节上限。source/manifest、离线环境和终末流程属于本次新稿，不能以旧草稿审阅代替新稿复审。

## 实际输入已闭合

原 v1 输入准备 `1a29cee7918-d253-8fbc` 仍 durable FAILED，原因 windows 单包展开 extent；其完整失败记录不变。

唯一 v2 续接 `1a29d02e1a6-d253-9189` durable exit 0，协议 `3424c4ce…32b929`，source `891cd7a2…a3e0`。它复核全部旧字节后仅追加 1,328 payload / 145,004,009 B 与 35 个 checksum；最终 14,517 vendor 文件 / 385,885,422 B（包含 checksum）和源文件前后全部核对。新下载、子进程、Cargo、模型均为 0。post-tree-fsync CPU 16.00299 s、wall 18.222585730 s；stdout flush 后资源门与 H 持久终态均成功。

协议绑定其 RESULT、durable status、stdout 原回执、完整 vendor 文件清单、360 包清单、实际独立 CARGO_HOME/config.toml、原源码清单和原失败 RESULT。完整 8 文件原字包已在 X230 自有目录封存，1,584,188 B，SHA `739c029cdb226f0e33cf196911ca9d964897cff488937ca6d9ef76a08058ce63`；它包含 5,667,374 原始字节，完整运输回收另记，不以摘要代替读回。

构建 driver 在 Cargo 启动前和退出后各验证：全部 1,137 source 文件 / 27,382,626 B、全部 14,517 vendor 文件 / 385,885,422 B、完整文件名集合、复制模式、360 份 checksum manifest、Cargo.lock、实际 config 字节及祖先配置仍不存在。它是字节和成员集的前后验证；没有声称内核物理阻止构建脚本写源目录。任何改变或多余 source/vendor 文件均拒绝成功。

## 单次构建范围

固定源码来源仍是 commit `3c9ee04059f2e9b5f7258b9f1ed7fa6e80e8283d`、tree `0239a5b8aacf88df4aad5a074962e19b7486b4a6`；Cargo.lock SHA `d3cda2ac15280c6c5dc864dee1a2eb8481ccbca790d71c54d7ed698c12e79050`。Rust 1.95 cargo/rustc 两个完整 executable 已重新通过正式 file_info 核 SHA，与旧记录一致；gcc13、ld.bfd、ar 使用已保存确切路径/摘要，并在执行入口再核。

唯一命令为 `cargo build --locked --offline --all-features --release --bin hepta-runtime`。最小显式环境固定 opt-level=0、无 LTO、codegen-units=1、无 debug、strip=symbols，并使用准备完成的独立 CARGO_HOME directory-source 配置。不要把产物叫原 release binary；它是实际新 identity，后续须按真实 SHA 绑定 F64 bridge。工具链动态库未全量封存，不声称跨环境位复现。

本次不运行测试、smoke、模型、HIA kernel、MCP 或编译所得 CLI，不安装现场，不读取或复活旧 ROG target。Cargo 的 offline 约束不等于操作系统网络 namespace；固定 build scripts 仍属于标准构建流程。私有 CARGO_HOME 可能由 Cargo 创建锁文件，已固定的 config 必须保持原字。

## 原已审资源语义保持

H 单核、MemoryMax **4 GiB 物理内存**、nice 15、wall 1500 s。子进程 AS 12 GiB 只是虚拟地址上限，不能当作实际 RAM；开始前读取内核 MemAvailable，要求至少 4.5 GiB。该值是观测而非资源预留。内核伪文件使用独立的字节有界读取，避免把 `/proc/meminfo` 的 `st_size=0` 当真实正文长度。

父 CPU 初始软/硬 30/1200，spawn 后降为 30/32；子 CPU 1130/1140。整个实际 H cgroup 的 CPU 在 1130 s 提前停，完成门 1200 s；内部 wall 提前停 1380 s，post-fsync/post-stdout 完成门 1480 s。CPU 计数包含运行中的后代，未使用只统计已退出孩子的数值冒充合并预算。RUSAGE_CHILDREN 的峰值 RSS 明示为累计子进程峰值。

输入完成后初始磁盘需至少 3.5 GiB 空闲，周期门 1 GiB。新 target+tmp 周期/终末上限 2.25 GiB，清理库存的绝对逻辑字节上限 3 GiB；每 5 s 扫描，单次扫描 5 s 内完成，最多 20,000 文件/10,000 目录。周期检查不是文件系统硬 quota，瞬时超限可能先出现后被拒绝。

每文件 RLIMIT_FSIZE 512 MiB；stdout/stderr 合计 4 MiB 周期/终末门；JSON metadata 每文件 8 MiB、累计 32 MiB 写前预留；唯一保留 binary 不超过 128 MiB，复制前已固定精确长度，逐块写前检查，不靠复制后才拒绝超长。

## 停止、清理和成功条件

Cargo exit 0 后先做原 SID/PGID 有界静止观测，live/unknown 就不发布 binary；finally 再观测一次，live/unknown 就不删除 target/tmp。仅这些新自有目录在删除范围，完整有界库存先哈希并保存 manifest，再删除；最终只保留一个单链接必要 binary、来源和日志。观测不是原子快照，不宣称捕获故意另建 SID/PGID 的逃逸进程，也不扩大 kill 权限。

SIGTERM/SIGINT/SIGXCPU 尽力保留失败，重复信号、SIGKILL、OOM、host 故障可能阻止 finally；不能从 unit 消失推断清理成功。所有原 v1/v2/v3 失败/取消保持独立。

准入成功必须同时具备：Cargo exit 0、输入后核相等、retained binary 完整字节复核、清理 manifest/receipt、result 和父目录 fsync、stdout flush 后资源门以及原 H durable exit 0。任何失败不会自动新 key 重试。本次新构建成功也不等于 F64 native→MCP 事务已执行，更不等于模型质量/NDU 已通过。

完整 `build_runtime_x230.DRAFT.py`、`PROTOCOL_DRAFT.json`、`PREPARED_LAUNCH_DRAFT.json`、`RESOURCE_CONTRACT.json`、`ACTUAL_INPUT_PINS.json`、`RECONSTRUCTION_IDENTITY.json` 均在本目录。旧摘要下的首次执行 key 尚未使用：`wsp0b80-x230-fixed-runtime-build-reviewed-once-v1`。
