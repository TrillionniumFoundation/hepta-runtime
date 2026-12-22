# 根代理的单次原生事件授权记录

本文件由执行子代理记录收到的根代理消息；它不是伪造的服务端签名或新的生产 authority。

根代理在完整阅读四运行源、生成 HIA、审阅稿、协议全部非 pin 字段和 40 调用表，并核对 17 个审阅文件 SHA 后，授权仅执行 `wsp0b80-hia-joint-safe-filter-native-reviewed-once-v1` 一次。要求保留全部输入、40 例、资源预算和源码，不自动重跑或扩大边界。

审阅协议草案为 36,186 B，SHA256 `d057d8c2cd38b22629e6f15ec40cc71e69983b6040cd773a8fd7498052ac0180`；审阅索引为 3,367 B，SHA256 `e2e2c39d3b9facac9842cc06dbe84d25777026f2da12f82179dfc7185293f795`。

根代理进一步明确：16 MiB IO 计量仅为 `native_once` 内工件加 linker 预留。根目录固定 `NATIVE_CLAIM.json` 是外层单次标识，必须另列实际小字节，不能把 `io.written` 说成整个工作目录所有写入。完整 H 终态与日志齐全以前，不得宣称完成。

非 alias 前提保持；50 秒 aggregate CPU 是完成验收门，不是父子共享的硬 CPU 配额；64 MiB 读计量只覆盖 harness 的 pin/readback 范围。

本次机械冻结只改变草案状态、execution/native-load 两项授权，并加入本授权记录和上述输出计量范围说明。四运行源、52 编译器文件、87 已准备文件、40 调用表、预算和实际算法保持原字。
