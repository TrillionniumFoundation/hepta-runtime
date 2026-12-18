# Gamma34 原生稳定筛查消费者：已构建，MCP 待执行

六份实际 Rust 源已经一次 rustfmt；676 源完整闭包 SHA 为 `a3b00bee9fa1bfde5b32c498bcf1af36186ea3edf486ac598d15532bd6624339`。原 674 源与旧 installed-mcp 全部保持不变。主程序构建一次、过滤测试构建一次，五项定向测试均通过，未执行完整 release gate。

新 installed-mcp 为 93,665,480 字节，SHA `161db069d3790b8bcfa57f46ee7550d9d23ba1ccdbe500a43101bf0b41b23496`。原始 BUILD_RESULT SHA 为 `cffd402f470fb6a3959e790a57fd6fa9029c84e3d4573ea0dcdae311a9b643f4`。构建 wall 为 379.766 秒，实际 cgroup CPU 为 350.005922 秒，memory.peak 为 6,223,155,200 字节；不采用终端 systemd 摘要中的 11.1M。CPU 1500 秒是每进程限制，不能写成 aggregate CPU 1500。

运行时稳定判断已经由 Rust BigInt 路径改为同一个已资格的 Gamma34 ELF；原 exact.rs 仅保留在测试编译中。每次成功 trial 先验证完整 checkpoint、generation、H、BP4 score、terminal、mask 与旧实际 dot 资格，冻结全部 18 个输入批次，然后用原生返回的稳定掩码构造未决行。当前 D 有 323 未决行，最多再调用一次原生 head 和一次 argmax。来源绑定与原 inverse owner、journal、重复 request key 语义保持。

`stdio_frozen_v1` 是尚未执行的完整新封套。一次会话共 12 个 tool call：20 预算成功，18 预算确实完成 18 个 screen 后拒绝并恢复父版，0 预算在准备前拒绝并恢复父版；成功和两个失败分别重复同 key，不能重复原生计算或恢复。预算合计 36 screen + 1 head + 1 argmax、4 patch；11 个 descriptor/snapshot parser 是源码分支推导，与真实导出调用回执分开。原 D planning gate=false，quality admission=false；验证只涉及保存状态的完整策略与不可变版本恢复。

构建与格式化的未知传输历史保留在原回执中，未新建科学身份绕过。93 MB 二进制保留在远端原输出路径，由完整 SHA 绑定；此公开增量不含模型权重、隐藏表示或私有世界数据。完整原件及待执行 MCP 封套已保存 Library，成员哈希逐一核对。
