# R3 保存答案的独立重复评分验证

**终态：REEVALUATION_MATCH。** 这是一项另行授权、另行计成本的重复验证：同一组 32 个已保存答案的 primary 布尔值逐项一致，四臂 primary 与 lenient 汇总一致。没有新增模型、生成、decode、训练、fixture 或质量样本。

**原评分完整 RESULT 和 journals 仍缺失。** 此处新生成并保存的日志明确属于 REEVALUATION，不能称为原日志恢复。原事件、claim、终态、成本及[原不可变缺失披露](https://github.com/TrillionniumFoundation/hepta-runtime/tree/9c88d311fd32822c5cc7421de9d46448ff97cf69/research/wsp_qwen_r2_r3_quality_actual_20261221_r1)不修改。

## 阅读顺序

- [完成报告](REPORT_ZH.md)：结论、保全边界、所有八格原 GPU_MEMORY_CAP 失败和单独成本。
- [公共结果投影](REEVALUATION_PUBLIC_SUMMARY.json)：全部 32 个预期/实际 primary 布尔值、四臂聚合和原固定统计。
- [比较投影](COMPARISON_PUBLIC.json)：新比较回执的安全元字段，保留原件 SHA。
- [独立事件账本](REEVALUATION_EVENT_LEDGER.json)：新增 32 extract、32 primary、32 lenient 顶层调用；不重复累计嵌套 CPU。
- [原字预声明方法](METHOD_PREEXECUTION_FROZEN_ZH.md)与[最终协议公开投影](PROTOCOL_PUBLIC_PROJECTION.json)：预先固定期望、调用上限、预算和身份。
- [执行包装源码](source/reevaluate_saved_answers_once.py)与[源复用清单](SOURCE_REUSE_MANIFEST.json)：唯一新增包装层及逐字复用的十个原源身份。
- [保全状态](PRESERVATION_STATUS.json)、[私包公开索引](LIBRARY_REFERENCES.json)和[发布恢复说明](PUBLIC_RECOVERY_NOTE.json)：区分完整新记录、仍缺失的旧记录与公开子集。

## 成本和范围

本次一次 outer、一次 owner、一次原评分 worker；新增 extract/primary/lenient 各 32 次，全部返回。完整被等待的 owner 及后代 CPU 为 8.307108999999999 s，加 outer 自身截至回执准备阶段的 0.032355456000000005 s，已知非重叠合计 **8.339464455999998 s**。报告的 owner 启动至退出和收集检查 wall 为 8.395341586998256 s；后代峰值 RSS 96,735,232 B。最后 outer 回执序列化、前置准备、Library I/O 和未知平台开销不在该 CPU 合计内；局部 worker/owner 样本不得再加。

八题仍是同一固定八题，32 仅为四臂乘八题的答案槽。原生成八格均在完整 ROW 后发生 GPU_MEMORY_CAP；本验证不改变其失败状态。原 fixed-summary 的相同计数、Holm 值与交互只是同一答案的重复汇总，不是新的显著性或泛化证据。

## 公开与私有边界

本目录不公开原回答文本、gold、provider 账号/端点、本机绝对路径或私有 Library 定位符。原十个评分源逐字复用；其中九份可在上述旧不可变提交读到，含实际账号绑定的 formal_evidence.py 只公开 bytes/SHA，完整原件保留在私包。新 wrapper 需这些原源、已授权私有输入、原依赖和冻结 release；本公开子集不是无需私有材料即可直接运行的完整环境。

完整新私包已在发布前保存，关键实际文件先逐件保存后再流式打包。该包包含所有新日志、完整 release-inclusive 预包及实际 claim/terminal。公开文件清单与逐文件 SHA 见 [PUBLIC_MANIFEST.json](PUBLIC_MANIFEST.json)。
