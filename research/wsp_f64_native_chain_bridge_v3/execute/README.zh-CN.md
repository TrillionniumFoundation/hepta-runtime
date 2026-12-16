# F64 bridge 新25项真实 crate 资格：执行修订 v3

本包尚未执行。它复用 v2 已完成格式派生的 11,040 个原源码文件（250,180,870 B），不复制或修改 Rust 工作区，不运行旧34资格，也不运行四调用 A→AXIS1 链。

## 为什么要新执行版本

原 H 1a27e68da1b-10ced-20cbc 已权威终止。FMT_CHECK 为0，BUILD_TEST为101，ring 的 C 编译器报告向 /tmp/ccHOeyuA.s 写入时 Disk quota exceeded。0项测试、0原生调用、0模型；全部后代已回收。原 RESULT、完整 stdout/stderr、控制源码和失败 target 均保留。

新版本把临时文件和 cargo target 放入 /home/qq/wsp_f64_native_chain_bridge_20261215_5177_v3/qualification_attempt_v1。TMPDIR、TMP、TEMP 明确同指私有0700目录，HOME不改。原native34实际测试 ELF 为177,952,944 B，超过旧 child FSIZE64MiB；因此仅把 child 单文件限制改为512MiB，与原 owner 和 binary identity cap 相同，日志独立上限保持。COMMON_V2_TO_V3.diff恰一行资源常量替换。

## 资源与范围

实际只读容量结果绑定1810 B/96d2a8d75ba48d0ba401f4522a5589a7667db9c7fc429413508f4c7e92339e5d，观察到/home/qq和原workspace同device66306、可用43,159,195,648 B，MemAvailable18,116,734,976 B。该观察没有证明quota余量。执行前重新要求内存/磁盘各≥8GiB，并在任务tmp保留一次1MiB写入、fsync和SHA读回；这也不是完整构建保证。

stage只校验源/工具链/失败原件/容量并create-only写入新控制目录，CPU20/30s、AS256/512MiB、主30s+收尾10s、H50s。实际资格继续1CPU、H MemoryMax8GiB、child AS≤6GiB、owner2400s+20s收尾/H2460s；所有六处运行调用的AST和25测试名与v2相同。离线all-features、原OPT0/CGU16不改；fmt检查、test no-run、列名、25个单测、example build、clippy按原次序执行。

## 精确执行

根节点审阅本包后只发一次UNEXECUTED_STAGE_REQUEST.json。成功stage原件会生成UNEXECUTED_QUALIFY_REQUEST.json，其中实际STAGE_RESULT的SHA已绑定；根读回后使用它原样发一次资格。Stage不自动启动资格。遇UNKNOWN只观察原key/job；任何失败保全原始输出。

通过仅表示这25项真实Rust测试和构建/格式/clippy门已完成。四调用真实HIA、原Runtime配置连接、模型质量和生产采用均不在此次范围。AI395 ELF也不能在Mac直接执行；Mac实际配置定位是后续独立适配的事实输入。

本地LOCAL_SOURCE_CHECK仅AST/文本/常量闭合，不导入owner，不运行Rust。PRE_FSIZE_*是发现第二资源门之前的原控制检查，保留作准备历史，不作为最终资格。
