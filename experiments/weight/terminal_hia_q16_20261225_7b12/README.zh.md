# 终端 NDU 决策的 HIA 原生资格

`build.py` 产生解析终端比较的 HIA Core、Q16 固定点接口和 237 个冻结案例。数学定义、误差界与范围见 `MATHEMATICS.zh.md`。这是一项对实际费用表示缺陷的原生诊断/决策构件，不是整个 Hepta Neuron 模型的收益改进声明。

## 已实际完成

live catalog `61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8` 下完成 artifact→context→candidate→Core verification→native emit→native verification→evaluation。Core SHA-256 为 `ba90459b960bcac8a87da34ae759f79368fd7cff89eb84b4587e79d4569c6932`；最终 ELF 为 `6f46e1df184e0b8a00e2fd4cb3476f5e982ee8ed6acc6e780b49cab1f7290b0d`。

237 个固定案例的 baseline/candidate native 与 VM 四路均与冻结期望一致。两路 native 共 474 次调用，warmup=0，repetitions=1；同样有 474 个 VM 观察。每路返回分布：STOP 55、PUT 65、CALL 69、ABSTAIN 41、INVALID 7。完整测量文件的 SHA-256 为 `328736f885ae101b20cda535b0128224392fb0cca4a553f6a54c83325bffaf42`，其逐项复核汇总为 `LIVE_QUALIFICATION_SUMMARY.json`。

baseline/candidate 使用同一 ELF，大小均为 13,712 字节，outcome=unchanged、adopted=false。编码一致性检查通过；live 全输入 lowering refinement 未被支持。不要用有限样本通过或编码重新生成相同来冒充后端精化证明。

## 成本口径

两次 native 子进程的总 wall 为 226,934,111 ns；计时循环中的 native+ctypes 累计时间分别为 494,529 与 478,558 ns。VM reference wall 为 3,650,635,485 ns；evaluation 到报告的 wall 为 4,362,842,736 ns。实验指标选择的是 artifact bytes，不能把这些单次时延差解读成优化收益。

`CONTEXT_COST_SUMMARY.json` 仅收录明确匹配本 context 的记录。原完整 ledger 有 3,313 条跨请求历史，原始 SHA-256 为 `426c7e5187716e568c887503c0dedb4fd3ff03085a89c1d0c0516d01cf980065`，完整原文件保留于私有归档。未归属的历史读取、模型 token/时间、未来调用和采纳成本不被强行归到本实验，也没有补成零。runtime 明确报告 full_search_cost_complete=false、net_optimization_benefit_proved=false。

## 可复核材料

源代码、冻结协议、工作负载、真实见证摘要、live 构建及评估回执、公开 API transcript 与数学文档随仓保留。原始 native object/ELF、完整 measurements 和全 ledger 保留在私有恢复包，按上述 digest 可核对。离线旧检查器及后继 CMOV 的源码、查询、负控与 UNKNOWN 结果在独立版本中保留，不覆盖本 live 记录。
