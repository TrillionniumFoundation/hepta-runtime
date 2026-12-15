# WSP → HeptaRuntime HIA 接线审计（隔离提案）

固定源：TrillionniumFoundation/hepta-runtime @ e4d9b0c9801bb6d1f52e3b689c99a7db7444e525。

本包只新增审计和源码提案，未改任何冻结已执行源、生产配置或 Git ref。没有 host/编译/测试/native/模型/solver/DP 调用。Git 逐字读取和 immutable blob 保存是本轮实际操作。

- AUDIT.zh-CN.md：具体字段/行为断口、17 Rust 接口、实际证据范围、P0–P6 最小模块迁移顺序及验收。
- ROUTES_AND_GAPS.json：17 项机器可读映射；wire、dtype、profile、数学值域、u64 ABI、retained owner 六项关键缺口。
- SOURCE_AUDIT.json：59 个只读来源及范围，历史实际调用与本轮 0 科学分别记账。
- typed_binding.rs：独立标准库类型边界源码。只验证 metadata/有限 binary64 词/支持和原生返回表示；没有 loader/FFI 调用。
- typed_binding.schema.json：对应 JSON 形状；跨字段约束仍须 typed_binding.rs 和可信 owner 检查。
- typed_binding_tests.rs：14 个未编译、未运行的纯测试函数。
- QUALIFICATION_PLAN.json：一次纯编译/测试的有限建议，须根另审并 GO；不派发 host 请求。

新增源码不是完整 Runtime owner，也没有把 caller 的匹配 metadata 升为科学 PASS。旧 F32/F16/BF16 拒绝策略保持。若向主模块接线，应先实现显式 engine/请求转换，避免 weight_call 注入 id/timeout 后直接送入严格 local envelope；再移植原 artifact/journal 和 native binding。

P0 中匹配的是完整 parent/candidate/source/feature/profile/world-law-state/coverage/goal/verifier/generation/scope。真实原生 word patch 的 expected-old 与整容器身份仍由既有 owner 核验，数值事实也仍由对应 verifier 给出。

所有 proposed compiler/test/native 成本都未发生。任何未来执行都必须新封版且只覆盖新增接口；历史 28/8 host 检查、48 transaction、78 kernel qualification 和20 retained-graph calls 不重复。原 UNKNOWN 作业也不因本包重发。
