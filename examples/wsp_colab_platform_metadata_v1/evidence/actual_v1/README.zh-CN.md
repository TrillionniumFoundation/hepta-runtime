# Colab qiqian CPU：单次平台元数据资格实际结果

## 结论与范围

实际结果为 `PASS_METADATA_ONLY_COLLECTED_RELEASED`。只有一次 CPU runtime allocation、一次 kernel 创建、一次 stdlib 探针提交和一次 release；原四项输出已完整取回并逐字节 SHA-256 核对。原始模型、Checkpoint、权重、图、优化器与 HIA 原生计算均未调用；没有安装依赖。24 项最终客户端检查、19 项计划检查及20项执行检查只证明本次元数据与生命周期合同，不是模型质量或原生 ABI 资格。

实际环境是 CPython **3.13.18**，`/usr/bin/python3.13`，Linux x86_64/glibc 2.39。没有证明 Python 3.12 可用。NumPy 2.4.6、SciPy 1.16.3、Torch 2.14.1+cpu 仅通过已安装发行元数据读取，未导入这些模块。CPU affinity 在探针内固定为一个核；CPU 10 秒、AS 256 MiB、文件 64 KiB 限制已从进程中读回。探针实测 wall 0.17305212899987055 秒、CPU 0.11178458200000001 秒。

## 原始执行与释放

原 `--help` H job `1a278f5af3e-10ced-1cdef` 只恢复日志，没有重发。唯一 plan/execute/collect H job 分别为 `1a27901c549-10ced-1ce76`、`1a27902ede5-10ced-1ce83`、`1a279066962-10ced-1cea5`；三者均有权威 succeeded/exit 0 与完整 stdout。cloud job 为 `3df9f943-1564-452a-bc8d-43a07954bead`，runtime 为 `m-s-ass1c0-1znlwq593c5rk`。release 在 2026-12-15T09:27:31.246815+00:00 确认；没有保留可重用的活动租约。

allocation intent 到 release 的已观察间隔约276.917秒。这不是平台硬 TTL 证明；plan 的900秒 reservation期限也不是 runtime TTL。读取中的 SSH 失败保留在 transport 下，随后仅做既有文件的只读恢复，没有重复 allocation、submit 或 execute。

## 字节证据

`original/` 保留 provider/collector 原字节，不重新格式化 JSON、不补换行；包括4923字节元数据、337字节 stdout、0字节 stderr、8135字节 router receipt。transport 中 H 工具返回的单个文本块也原样保存，避免将超过 JavaScript 安全整数范围的 request fingerprint 先解析再序列化。推导摘要和客户端门禁另存，不能替代原始回执。

源与请求在 allocation 前已封存在 runtime blob `654875de04444c9253a13e2447814b44b05676e1`；完整已安装 CLI 源的载体仅存在已授权私仓，公共包只记录其身份。此次提交不更新任何 Git ref。

## 后续66次整数任务

此次成功没有授权新的科学执行。后续必须重新冻结具体请求与输入身份，并适配实测 Python 3.13。当前已审 installed router 对 Colab 拒绝 input references/private-input-manifest，且 source上限262144字节；不能将约27 MB私有输入塞入 source、假称已有正式 upload，或绕过正式 guard。需先核实正式的私有字节 staging路径、任务 owner 与停止/回收范围。该问题不影响本次元数据成功及已确认 release。
