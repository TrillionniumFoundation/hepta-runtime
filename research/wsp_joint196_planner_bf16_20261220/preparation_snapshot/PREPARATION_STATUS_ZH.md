# Joint196 规划接口与 BF16 原生字节补丁：源码准备

本包新增可审阅的实现，当前状态是 **准备完成、尚未编译或执行资格测试**。本事件没有优化器、真实模型前向、Actor、DP、真实 checkpoint 修改或原 owner 事务。生成 HIA 文本 1 次只计源码生成，不能计作编译或原生通过。

## 1. 本次实际写出的代码

| 文件 | 实际职责 | 当前资格边界 |
|---|---|---|
| `weight_joint196_plan.rs` | 固定 Joint196 语义目录；完整 196 个 F64 字与 Q147 变化映射；约束、路径、目标及保存价值证据绑定；生成原 `f64_gzip::PatchRequest` 和原 `RestoreRequest` | 直接引用已有 Rust owner 类型，不模拟 owner；未安装新 MCP route；不求解或评价价值 |
| `weight_joint196_plan_tests.rs` | 8 个预写人工测试，含负零 Belief 保护、跨模型证据拒绝、原 owner 撤销回执绑定 | 尚未运行 |
| `weight_joint196_linear.rs` | 对有限 binary64 系数与参数的精确整数线性余量检查，保留严格/非严格比较差异；3 个预写测试 | Rust host checker，不是 HIA solver；不自动证明约束覆盖、父中心半径或策略价值 |
| `generate_bf16_scatter.py`、生成的 `.hepta` | 新 HIA ABI：16 位原字 scatter、生成逐字 inverse，先检查全部记录再写输出 | 独立 BF16 ABI，未继承 F32 批量内核资格 |
| `bf16_reference.py` | 不使用浮点的独立字节参考和 17 个固定人工 fixture | 参考与 fixture 尚未运行；不是 native fallback |
| `qualify_bf16_scatter_once.py`、`bf16_qualification_owner.py` | 单次编译和 17 次目标 native 调用的有界资格入口、调用日志、失败保全 | 需要独立 release 和准备包保存回执；本轮未启动 |

原 `hia_builder.py` 完整沿用已有文件，字节 SHA 为 `09ae8565d4e57c96a65f5d7f904a588e256c826ef805e171cf4989ff72e2f9c1`。原 F64 bridge 的 52 项编译器闭包已只读逐文件核对全部相同；编译器实现身份仍为 `1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275`。这是输入身份核验，不能替代新源码的编译结果。

## 2. 规划接口如何接原 owner

输入先完整提交 196 个 little-endian F64 字。索引 0–146 是三个 49 维 continuation Q 行；147–195 是冻结 Belief 行。接口对完整头摘要、Belief 原字（包含正负零差别）、非 Q 原 JSON 承诺和上下游身份分别绑定。数据设计摘要与编译约束问题摘要是两个字段，避免把二者混同。

计划还绑定唯一目标、其保护路径、mask、原 hidden 行摘要，以及 reference comparison、path comparison、target comparison、Belief trust 和 parent radius 的来源。这里对来源和身份做检查，没有暗中把调用者提交的“约束通过”当成已验证事实。

完整计划摘要成为原 owner 的 `request_id`；真正修改时仍由原 owner 重读全部 gzip、检查 196 字投影、全部非 Q 原 JSON 字节、源中心精确步长、kernel/profile 和持久 journal。`bind_inverse` 只接受与这个计划相符的、来自 operator 已记录原 owner 路由的字节摘要，生成原 owner 的撤销请求。它不调用 owner、不伪造 artifact ID，也不改变原始 gzip 或线上指针。

目前已资格的 `SavedPolicyIdentity` 门特指旧 576 / 13,452 状态事件。939b 的保存价值证据不能自动冒充那个原生策略身份。对 939b 后续接门，仍需明确的新 operator 准入合同；不能用 `HeadIdentity` 宣称行为质量合格。

## 3. 新 BF16 ABI

目标是公开 Qwen 两张 `[1024,3584]` 的 `down_proj` BF16 差分可复用的字节组件。资格事件仅使用人工数组，不加载这两张真实参数，更不加载完整 Qwen。

每块最多 32,768 个 BF16 字，记录格式为 `(local_index:u32, expected:u16, replacement:u16)`；头部还绑定事务原始 artifact 和计划摘要。kernel 用已有 `u8` 加载/写入及整数移位组装 16 位原字，没有 F32 或 F64 数值转换。修改前检查范围、严格排序、唯一索引、非空变化、可编辑字有限和每个 expected 原字；全部检查完成后才复制和写输出。输出同时包含修改后的完整块和交换 before/after 的 inverse 记录。

一个最大块输入 327,808 B，输出 327,680 B，共 655,488 B，低于原 borrowed-byte export 的 1 MiB 边界。两张张量共 7,340,032 个 BF16 字，可分 224 个完整块。实际只需要处理有变化的块；224 次 forward 加 224 次 undo 是未来全覆盖的上限，不是本轮已经调用的次数。本轮人工资格计划只有 17 次 native 调用。

原 safetensors Rust tensor 层已经识别 BF16，但原 HIA cohort 资格是 F32。新模块不会复用 F32 的已通过标签。BF16 kernel 也不自行解析 safetensors、校验全文件摘要或原子发布完整模型；这些需要后续接原 owner 的独立事件。

## 4. 质量证据的限制已经写入接口

939b 在已暴露 49 个世界、20,592 状态和共同混合参数 theta 上的保存证明仍限于那个集合。随后 Fresh6 固定模型的新 128 个世界已有回退：相对 576，每条 law 的 IID 为 18 增 / 7 减 / 39 相等，OOD 为 4 增 / 3 减 / 57 相等；预先指定四端点 Holm 校正 p 分别为 0.1731410026550293 和 1，均不拒绝符号原假设。这里是读取已保存汇总，没有重跑任何求值。

因此 `ApprovedEvidence` 必须携带准确世界集合与 law 合同，并限定 `exposed_finite_design_only=true`；输出固定保持 `quality_admission=false`、`new_world_generalization_checked=false`、`global_NDU_promotion=false`。当前所有已见新世界不能再次当作未曝光测试集。

## 5. 仍待完成的资格和能力

下一步可分别审阅并释放 Rust 11 项人工测试和 HIA BF16 的 17 项人工字节资格。两项必须独立记成本，任一失败保留，不自动重试或改变输入。旧原生头资格、Actor/DP 和 MCP stdio 成功记录不重跑。

这套接口尚没有原生约束求解器、自动发现任意模型内部电路的能力，也没有将外部 LP 重新命名成 HIA planner。现在补上的是明确的语义与证据合同、精确线性检查实现、原 owner 的 typed patch/inverse 对接，以及可独立资格的新 HIA BF16 运算。进一步的最优方向规划、完整约束覆盖和新世界价值仍须分别证明和验证。

## 证据来源

本包 `EVIDENCE_SCOPE_READBACK.json` 记录 all49 与 Fresh6 已保存汇总的原始文件 SHA、精确 JSON 字段及取值；`SOURCE_MANIFEST.json` 记录本次新增源码；原路径、完整准备协议、52 项编译器闭包与主机输入映射保存在私有准备包。公开文件不包含模型参数、私有逐状态数据、用户 Library ID 或机器路径。
