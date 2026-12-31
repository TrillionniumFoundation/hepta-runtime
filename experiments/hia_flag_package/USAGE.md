# HIA 条件计划本地包

只需要独立安装的 Node.js 22 或更新版本。将本目录整体移动，下面的文件均可只读。
在本目录运行以下命令，或将 agent.mjs 换成其绝对路径。运行结果请保存到包外。

```sh
node agent.mjs verify
node agent.mjs test
node agent.mjs replay
node agent.mjs stdio
```

verify 检查目录内的受控源码和清单并打印包摘要。请和来自可信构建器的摘要比较。
摘要检测变化，不证明发布者身份。test 在进程内复核冻结记录。replay 通过真实子进程管道检查同一会话。
stdio 使用标准输入和标准输出，每行一个 UTF-8 JSON-RPC 消息，最长 65,536 字节。
运行时无需 Git、源仓库、编译器、npm、Lean 或 Z3。

## Agent 使用步骤

MCP 客户端命令为 node，参数依次为本包 agent.mjs 的绝对路径和 stdio。
完成 initialize 和 notifications/initialized 后调用 tools/list。
工具结果的第一个文本段是 JSON。发生协议错误或 isError 时不要使用任何产物。

1. 调用 hia_module_flags_guide，取 samples 或 v1 中的一项，按需选择 platforms、objective 和 minimumSaving。
2. 调用 hia_module_flags_suggest，取回该请求的 context 和 plan。
3. 将这两项加到原请求，调用 hia_module_flags_select。KeepBaseline 返回已核对的原件和原因。
4. 只有 SelectCandidate 才能调用 hia_module_flags_emit。加入 selectedSHA256，
   值取上一步的 receipt.artifactSHA256。对每项 objects 按 sha256 核对 hex 解码后的完整对象。

条件计划工具只接受五个固定 Core 的两种精确原文和相应已绑定计划。
可选目标为 Linux、Android、macOS、iOS、Windows 的 ARM64 及 Linux、Windows 的 x86-64。
标准标量与跨函数工具仍遵循各自原有的受限范围。服务按字节数比较，
不在请求中调用证明器，不链接、执行或部署提案，也不提供设备计时。
本说明适用于包入口，runtime/ 中的上游文档保留了面向源码树的路径。

用途与来源见 NOTICE.md。请在取得相应权限后再向第三方提供含 Hepta 代码的包。
