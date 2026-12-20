# 准备包恢复与资格入口

本包没有执行结果。恢复源码和执行资格测试是两件不同的事。

## 已保存的组件

私有 ZIP 中的 `event/` 包含本次源、生成 HIA、静态证据范围核对、协议、拟接入模块及证明。`compiler/` 保存原 F64 bridge 的完整 52 项编译器闭包，文件字节须与协议一致。`host_images/` 保存协议列出的实际 interpreter、libc、libm、linker、fenv header、taskset、timeout 字节，用于恢复身份核对；这不是完整操作系统或 Python 标准库镜像。`ARCHIVE_MANIFEST.private.json` 对每个 payload 分别列出大小、SHA 和原来源路径。

Rust 完整基座使用此前已成功保存的 `HeptaRuntime_Gzip_F64_MCP_Test_R4_Preparation_20261220.private.zip`，26,622,841 B，SHA `258f0edb0e80e9a6db94f5582d6fcb2242779fcdc4e3e07a7197f9e73cb4493a`。本包包含它的 719 项源 manifest、8 核心 pin 和保留生产 binary 的映射，不再次复制那个 97 MB 已资格 binary。新增源仅 3 个 Rust 文件与 `mcp/mod.rs` 的两行声明，拟测试闭包为 722 项。

## 恢复规则

1. 对 ZIP 做 CRC 检查并核对外层 SHA，然后逐 payload 核对 manifest。
2. 冻结协议含原绝对路径；不能声称任意目录解压即可按原 identity 重跑。应恢复到原路径并核验，或明确另建路径/运行时准备修订，并再次保存与审阅。
3. 编译器闭包、运行时和源码任一字节不匹配时停止，不能改 pin 使当前环境冒充旧环境。
4. 原已资格 MCP 生产 binary 和 8 核心文件保持原样。本包没有安装新 route。

## BF16 资格候选命令

`bf16_qualification_owner.py` 接受冻结协议 SHA、独立 root release 的完整 SHA 和 Library 前置保存回执 SHA。完整 argv 由具体 release 文件落地后绑定，不使用请求方任意 kernel/ELF/compiler 路径。源码中的入口对 event key、协议状态、全部源码/编译器/主机文件重新核验。

拟执行一次 assembly、两次 emission（包括原 compile wrapper 内部再次 emission）、一次 wrapper link、一次目标 ELF 加载、17 次 native 目标调用、17 次独立字节参考和34次 fenv 读取。每个 target call 在调用前保存 intent，返回后保存原状态与字节；首个失败停止，所有失败保留。没有完整模型读取或前向。

资源合同是 worker CPU60/61s、AS512MiB、FSIZE8MiB、wall90s，owner 等待120s及最多5s清理，外层命令另需150s限时。owner 使用自己的进程组和 worker/linker parent-death guard，不宣称 systemd cgroup 隔离；这一实际监督方式仍须根审阅。该有界 Linux x86_64 ABI 测试复用现有精确主机身份，不需要 GPU 训练资源。

## Rust 资格仍是草案

`RUST_TEST_PLAN_DRAFT.private.json` 固定了新增11个测试和单次 `cargo test --offline --locked --no-default-features --features remote-fs --lib joint196_ -- --test-threads=1`。需要先完成隔离722项源码 stage、desktop Cargo/依赖身份核对与新 supervisor 冻结，才能启动。预计单命令360s、总监督450s；当前没有执行授权回执或结果。不得把此前 MCP7项测试成功当成本次11项通过。

BF16 原生成功后，公开 Qwen 两张真实 BF16 张量的 scatter/undo 是另外的字节实验；仍要冻结真实 input/diff、确切 dirty-block 数和 owner 全文件关系，不自动扩展为模型质量评价。
