# 原生 MCP→HIA 路由：冻结源码独立审阅

结论为条件性静态通过，尚不把它称为真实运行通过。driver SHA 为 `54598ba59ffbf96db520d1d70cac9b57b12ee55ec7329132d5329c3e877d4307`。

源码给出 20 次工具调用、9 个拒绝、7 个会话、4 个不可变完整模型制品；其中两次原生 inspect 和两次完整 SHA 锁定 read。HIA 原始和重复 patch 共 2 次，原始和重复 restore 共 2 次，变更 profile 身份的 patch 在持久意图冲突之前已执行 prepare_changes 共 1 次，因此按冻结控制流推断内核调用 5 次。此数没有独立运行计数器，须保留 expected/inferred 表述。

完整父本/候选、98 个编辑词、配置身份、旧 Rust 制品恢复路由、拒绝前后 artifact/journal 快照及原始 MCP 回复 ID 链均有相应检查。这里不执行模型、planner、gate 或新质量样本。

证据保全有一项边界：finally 中先 close_session，若关闭自身抛错，后面的 transcript/RESULT 写入可能跳过；preflight 也位于 try 外。已告知实现者不得暗改冻结版本，失败时保留 stderr/owner 原记录并明确缺失，机械修复需另行冻结。正常完成路径未见因此产生的计数或接线错误。

未复核构建后的二进制、真正调用结果或全部 release gates；RuntimeConfig 禁用时的序列化字节兼容性应由冻结 Rust tests 证明，不能仅从此 driver 宣称通过。
