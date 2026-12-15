# Global axis reference-value sweep v1

这是原 event/cost 审计之后的独立新实验源码。旧审计只有几何和成本，没有根价值；本次的价值扫描尚未运行。入口按资格和科学两阶段分开，源目录保持完整封存。

- 数学与作用域：MATH_AND_PLAN.zh-CN.md。
- 原76角色与全部SHA：INPUT_PINS.json。
- 固定预算／证据语义：PROTOCOL_FROZEN.json。
- 只读原件位置和未来唯一新目录：CONTEXT_TEMPLATE.json。
- 具体 bootstrap 和两次分离 owner 入口：UNEXECUTED_ENTRY.json。
- 已复用6模块原身份：SOURCE_REFERENCES.json。

run_phase.py 的 QUALIFY 只允许11个新增合成检查，0原数据。SWEEP 必须绑定同封存源资格 COMPLETE。materialize_request.py 只构造请求；它不启动 child，也不读原科学 spools。owner.py 每请求最多一个 child，exclusive run_root，原身份未知或失败不得重投。

本次最多35188增量 Bellman 行与77848边项，完整2938参考区域。整个域含 A，无额外 allstateSafe／T5／逐根不降约束。最多两点只作 parameter-word/reference-action 提案。对两点的未来实际 Actor／风险通过不能充当完整风险约束轴最优。

所有原件 paths 是继承的只读文件。source staging、实际资格、实际科学、公开/private 归档必须分别记账。本交付可进行源码 hash／AST 检查；未包含任何 Hepta 数组解码、新DP或新native执行。
