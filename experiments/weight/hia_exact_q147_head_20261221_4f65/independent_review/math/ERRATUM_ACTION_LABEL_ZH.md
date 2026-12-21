# 动作标签更正（不改原审查原件）

原独立报告 `INDEPENDENT_MATH_SOURCE_REVIEW_ZH.md` 的 SHA256 为 `fb22ea15cc1fef4830c2201b11df89ba5f9c53e7ae67a93285927963ce9455d3`。其第 1 节写成“WAIT 为零”，动作名称有误：本模型 action 0 是 **STOP**，其分数为零；action 1 才是 **WAIT**，使用三个 Q49 形式中的第一个。

后续应将该句理解为“STOP（action 0）为零，两个 terminal 各自使用保存原字”。原核验实际按 `score_address` 的索引逻辑审查：0→零、1..3→Q49、4..5→terminal；因此这只是文字标签更正，不改数学表示、源码、protocol、输入、预算或准入结论。原报告与原元数据回执完整保留。

本更正没有启动任何宿主资格、数学向量、编译/汇编/native、真实参数、模型、Actor、DP 或 solver。
