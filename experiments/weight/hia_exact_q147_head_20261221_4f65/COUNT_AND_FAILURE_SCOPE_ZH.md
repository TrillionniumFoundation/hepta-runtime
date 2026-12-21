# 原生资格计数及失败口径补充

本补充不修改已经执行的 HOST_PREPARATION_PROTOCOL、HIA 字节或任何宿主期望原件。

输出 header 的147、49n、2n，分别表示一次完整有效批次中经预验证的共享 Q 输入字、H 输入字、terminal 输入字；它们不是全部载入或尾数解码次数。实际乘积循环对每行另执行147个 Q 尾数分解和147个 H 尾数分解，两个 terminal 再分解一次。42个有效批次/360行的源码推得计数为：共享 Q 预验证6174字、H预验证17640字、terminal预验证720字；乘积部分 Q 解码52920、H解码52920，terminal算术解码720。52920个精确乘积使用105840次u64小乘；53640次wide加减遍历1180080个limb；合法分数比较813次。这些是固定有效路径及已经保存期望所确定的逻辑计数，不是硬件访存/指令计数；62个拒绝路径在停止前的验证读取另有前缀成本，不以这些有效路径数字冒称全部工作。

status7 只表示内核正常返回的内部错误。若 HIA trap/abort、ELF 加载异常或进程信号终止，宿主必须保留原信号/退出码、未匹配 intent、原始输出前缀与 unknown work，不把它改写为返回7，也不重跑唯一 key。完整通过还要求正常回收、strict RESULT schema及冻结协议身份、全部104个配对返回和FENV控制态观察门。

三个 native buffer 必须为互不重叠的独立带canary区域。宿主在调用前验证 payload hash 与固定manifest，在调用后保存完整 before/after 缓冲区、原始返回与FENV快照。内核 header 比较仅绑定给定头部，不自行认证checkpoint来源；本批全部为手工合成输入，不转借真实模型资格。

当前来源：HOST_PREPARATION_PROTOCOL SHA80316ac553d2438f4e846370725d32be2ad1c61c1ed714c4cca4196d668db949；宿主结果 SHA013b807ef61d5171d7a6f428842375b53021c919c690918a41307cbbe4c33e01；生成HIA SHA50900404b7f1a8ce6e89999036b5781ad764e5eaaa01eba24d7a1af7af670dc5。后续原生执行必须另冻结、独立审查及根准入。
