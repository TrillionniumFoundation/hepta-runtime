# V5：测试模块路径的独立 no-run 构建

本次只修复 V4 编译器 E0433 指出的新增测试路径。实际 `weight_artifact_f64_gzip.rs` 以 `mod rawmass_value;` 和 `mod tests;` 声明同级子模块。`qualify_directional_residual_counts` 的可见性为 `pub(super)`，因此测试调用改为 `super::rawmass_value::qualify_directional_residual_counts()?`。该行以外的测试源、22 项元数据用例及全部生产源码均保持原字。

## 原失败保留

V4 的唯一作业 `1a29777ea4e-d253-2bda` 已退出：外层 1、Cargo 101，0 tests/native/model/DP。新 source copy 完成 723 文件、18,502,355 B；新旧源与 59 件保留文件前后校验通过。失败的 Cargo CPU 70.577693 秒、完整 cgroup CPU 77.919016 秒、峰值 3,993,346,048 B 均保留。完整失败包已保存，`BUILD_RESULT` 为 52,912 B、SHA `7d483d99495989f2770aeb18145cf1d33352a0ef0f0996e5a18887255f45e952`。

新请求是另一项明确计费的构建，不重新进入 V4 的 claim 或 output。新的完整源从已核验 V4 723 文件复制到独立 create-only 目录，仅替换测试文件一处模块路径。新源总量 18,502,323 B；12 个生产输入的 implementation 仍为 `9573c412241ad341b166d24a754659de182bcd1bbcbedba56a6bd9a10309e27a`。

## 唯一动作与前后绑定

一次 create-only source copy，加一次原 `cargo test --locked --offline --all-features --lib --no-run`。没有测试二进制执行、原生参数补丁、24 图重放、Actor 或 DP。复制前核验实际 V4 source-materialization 终态与失败 BUILD_RESULT；对全部 723 基础源、全部 723 新源、360 crate 归档、8 主机文件及 83 个保留原件进行完整前后校验。83 件包含原 V2 两次补丁的证据、V4 完整失败日志/claim/材料前缀、原 source overlay 与协议，不能覆盖。

编译成功仅冻结实际测试 ELF 的完整字节 SHA、来源和主机条件；22 个固定元数据例与新的五次补丁仍须后续独立准入。此前 V2 两次实际补丁已消费；未来五次通过时累计为七次，不能把旧失败删掉。

## 原资源封套保持

单个 Cargo child 的 wall 上限 500 秒，CPU soft/hard 600/601 秒每进程、AS 10 GiB、FSIZE 1 GiB、affinity 0/1。整个 driver alarm 600 秒，正常 process 外层 650 秒；cgroup 200% CPU、12 GiB 内存、nice 10。源码复制、完整哈希与最终保存均在同一原封套内。前置可用内存至少 14 GiB、磁盘至少 4 GiB；两日志各最多 8 MiB，保留 ELF 最多 512 MiB。driver 不宣称独立进程 CPU 上限或以 child CPU 代替实际 cgroup 成本。

任何失败保留当前 claim/source/output 前缀；未知结果仅按此请求身份对账，不自动重试。只有根节点审阅冻结 REQUEST 后可发起一次。当前准备仅执行文件复制、AST 解析与字节绑定，新增 Cargo/test/native 为 0。
