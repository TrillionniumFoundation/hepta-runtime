# Car 原失败：末尾语句与独立收尾方案

本文件仅静态阅读已冻结源码和原已保存 JSON/ZIP 目录，不运行 JAX、Actor、环境或原事件。原唯一事件 `1a29670bef8-d253-1c8c` 保持 FAILED：child −24（SIGXCPU），owner wall 193.242680072 s，owner 与后代合计 CPU 180.358966 s。原预算 180 CPU / 240 wall 不改。52 个逐字检查和固定 key0 的 256 tick 诊断前缀通过，不替代整个资格通过。

## 能定位与不能定位的边界

原 `qualify_backend.py` SHA `d3c7de60df05900d8fc648cc439d2d5e4ae08beab95645e87bdaec1d75c48007` 的 `CHECKS_FRAME_SKIP_1.json` 写入位于整个 `(2, 1)` 循环末尾。该文件是累计 52 条，不能再加前一文件的 26 条。保存的最后检查之后约 4.2 秒出现 SIGXCPU；没有逐阶段 CPU 或末尾语句日志，不能确定死于某一个 hash，也不能把“像是在身份收尾用尽 CPU”写成已经证实的故障点。

正常控制流在最后 CHECKS 之后依次执行：

1. 再枚举 CPU 事件是否有 GPU descriptor。
2. 对 jax/jaxlib/flax/numpy/jax2d/jaxgl/kinetix 七个实际模块来源调用 `stable_pin`。
3. 读取 `/proc/self/maps`（最多 1 MiB），解析全部真实映射文件；对每个文件完整 SHA，累计文件字节门为 2 GiB。该函数直到全部完成才返回，不持久化逐文件进度或 maps 原文。
4. 写 `NUMERIC_PROFILE.private.json`，再把 result 置为 accepted。
5. 无论成功或异常，finally 都重新校验 4 源、72 输入，以及全部 14,436 个已安装文件，再计目录大小，最后才写 RESULT。

NUMERIC_PROFILE 和 RESULT 均不存在。因此可证明原控制流没有成功保存完整数值身份及最终收尾；**不能唯一确定**是在步骤 1–3 被杀，还是它们先抛异常后进入 finally，再在全量收尾被杀。源码只捕获 SIGALRM 为 Python 异常；SIGXCPU 采用默认终止，不能指望 finally 完成。

## 实际输入规模

原 INSTALLED_FILES.private.json（SHA `d15000ddbf717998ae1167348990fbf0ecbb19d1b60236ccbb66862f87a0cdbc`）明确含 14,436 个普通文件、4 条符号链接，普通文件总计 **1,057,726,494 B**。相同全库完整 hash 在 preflight 和 terminal 两处，声明的双次读取为 **2,115,452,988 B**。这不等于原失败中 terminal 那一次已经完成。

另有 72 输入共 2,325,041 B、4 源共 39,868 B，以及 maps 中实际激活文件的额外完整 hash（实际文件集合和总量未保存，只有 2 GiB 上限）。最大的已安装文件包括 xla_extension.so 279,963,168 B、libjaxlib_mlir_capi.so 88,607,984 B、ffmpeg 可执行文件 79,826,272 B。全安装目录比实际数值映射集合更大，两者职责不同。

`RLIMIT_CPU=180/181` 设置虽在前置全库核验之后，Linux 进程 CPU 限额仍是累计值；前置 hash 的 CPU 没有被重置。原 result 也明确试图把前置与末尾身份成本都包含进同一资格预算。不能删去这些成本后声称在原预算通过。

## 可审阅的收尾修订建议（尚未执行）

首先可做一个**独立纯 I/O 收尾审计**：绑定原失败 receipt、全部 52 条检查/参数字/完整 NPZ SHA，重新核原源码、输入和 1,057,726,494 B 安装清单及 4 链接；保存逐批 intent/complete、完整 CPU/wall。它可关闭“当前这些原字节是否仍匹配”的问题，但不会恢复原进程未保存的 maps，不会把原 FAILED 改成 PASS。这一阶段 0 import/Actor/environment/quality seed。

未来需要新的数值执行时，采用**明确的新事件与分阶段预算**，不重启旧 key、不覆盖旧输出：

- 把完整安装清单的 pre/post hash 放在独立有界 I/O owner 阶段，保留全量 SHA，全部 CPU/wall计入总成本；资格 worker 前后检查同一组 descriptor/stat 与源身份，不将移出 worker 的工作称为免费。
- 在首次数值调用前、完成固定调用后分别持久化 maps 原文及规范路径/stat。完整映像 hash 可在独立纯 I/O 阶段做，要求前后文件身份不变；若变化或原 maps 缺失则拒绝，不能用事后重建名单顶替真实记录。
- 每一昂贵阶段前后落可核 phase receipt，保存累计调用与 CPU。首次真实数学工作结束立即写不含 accepted 的 NUMERIC_WORK_RETURNED 前缀；最终接受仍须全部身份/资源门通过。
- SIGXCPU 可加一个只尝试写小型失败回执的 handler，但不能据此保证在 native 代码或硬 kill 下必定写出；owner 仍记录真实信号、缺失输出与失败。

上述是 prepared 设计，不是已获新科学授权。是否再做新的功能资格、具体预算及是否能复用旧检查，必须单独冻结，不能在看到结果后扩旧预算。**新纯 I/O 结束身份不能被叫作旧进程的完整数值 profile；原三臂 1,024 次质量评测仍未执行。**

原失败完整包已保存 Library `libfile_fde3_f-3cc858ee55748191977c175b44219dd2_8da960a3c0b48191a74898256d846263` v0（2,799,915 B，SHA `38a3887a7c24b1c3516c09a78b7bee616e74857c96fe34c602f960be0e078516`），Git `fc0cc05790c18ffe61f62891b0d0e5f523753347`。本新静态分析不改变该原封归档。
