# 完整 196 维原生 R4：已有能力与实际缺口

状态：只读审计和设计准备。未运行新的参考范数、HIA、assembler、模型、训练、Actor、DP 或 checkpoint 构造。未改 `runtime-wsp` 或已资格化 dyadic128 v2 文件。

检查的 Runtime 工作树 HEAD 为 `c6cefc305ee2255522d67ebf297d83c9c4f84e4f`。文件身份另列 `SOURCE_READ_PINS.json`；本结论按实际读到的字节作出，不把工作树 HEAD 当成所有当前字节的替代。

## 已有能力

| 位置 | 已有实现 | 与目标的区别 |
|---|---|---|
| `runtime-wsp/src/mcp/weight_norm.rs` | 最多 1024 个有限 F32 before/after 的精确平方和，9×u64=576 位整数，单位 `2^-298`；F64 半径也精确拆解后比较 | 输入是 F32，不能容纳原 F64 中心和保留的 F64 B49；中心语义是给定 before/after，不能自动当作原独立 R4 参考 |
| `runtime-wsp/src/mcp/weight_artifact_f64_gzip_codec.rs::exact_step` | BigInt/BigUint 精确 F64 Q147 更新平方和，单位 `2^-2148`，有 4224 位 envelope | 明确仅遍历 `head[..147]`，输出 `original_parent_radius4_recomputed=false`，不是完整196维原 R4 |
| 同文件 `parse_model`、`changed_q` | 原 gzip/JSON 转成 4×49 个 F64 字；前三行 Q147、末行 B49；保留非Q JSON 原始 token，检查 B49 原字不变 | 负责来源与编辑范围，不是原生范数计算；必须继续保留，不能由 R4 通过替代 |
| `experiments/weight/hia_f64_q147_bridge_20261220_v1/source_preparation_v1/source/exact_f64_budget.py` | Python 精确 Q147 source→target 步长，明确不调用旧 F32 预算 | 同样是宿主 Q147 步长，不是原生 full196 R4 |
| `experiments/weight/hia_q147_native_actual_20261220_v1/source/run_native_q147.py::exact_radius` | 宿主端把 native Q147 和固定 B49 拼成完整196字，对原 parent196 用 Python 整数计算全部196项并与 `16<<2148` 比较 | 已有正确的完整宿主参考，应复用语义；此函数不是 HIA/native 范数算子 |
| `neuron_audit/e6_shared_solver/source/exact_shared_final.py` 与 `load_shared_problem.py` | 另一已冻结 exact full196 门与原4×49布局 | 仅引用现有算法和历史证据，本任务不重跑它们 |
| `native_exact_dyadic_box/source/limb_primitives.py` | 已资格化34-limb清零、加减、比较、移位和有限F64幅值拆解算法；零/有限输入的边界已有实际验证 | 差的2099位幅值放得下，但直接平方及196项和需要4206位，不能原样在34 limbs内计算完整分子 |

在所检索的上述 Rust 模块及 `experiments/weight` 的 Python/HIA/方法文件范围中，未找到已资格化的原生完整196维精确 R4 平方和算子。已有数学参考和输入语义足够，缺口集中在新的整数 native 算术和它的功能验证。

## 复用边界

1. 保持原 gzip/JSON parser 的拒绝域与原字保护。它对整数 token 要求精确可表示、对 Q147 另有已资格化幅值上限；新纯数学 kernel 接受所有有限 F64 字，不会自动扩大 owner 的可接受 JSON 域。
2. 新 ABI 接受全部196个 `(original_R_word, candidate_word)` 对。原 R 不能换成当前编辑源、q0 或 e6。候选 Q147 若来源于 F32，必须先作精确数值 lift 到 F64；B49 直接沿用原 F64 字，不可再量化。
3. 保留旧 JSON/字节/非Q/绑定门。R4 只是一个数学谓词，不能证明候选属于所声称的 artifact，也不能证明 B49、上游或其他文件未变。
4. 不改旧9-limb F32预算、不改旧Q147更新预算、不改已冻结34-limb源码。新实验目录独立发射66-limb累加部件，沿用其已经验证的 carry/borrow/比较算法及当前 compiler。

## 实际 opcode 能力

已读保留 compiler 的 `hia_opcodes.py` 与 `hia_program_native.py`：整数类型至多64位，word-memory只列 `buffer.load.u64.*` / `buffer.store.u64.*`，没有可直接假定存在的 u128 或 u32 word-memory接口。因此本设计只使用已经存在的 u64 load/store、移位、位运算、checked/wrap整数运算、比较、分支和固定 buffer fill；不引入新编译器 opcode。

完整平方和采用每个F64的53位mantissa稀疏展开，避免把34-limb通用大整数乘法作为新依赖。详细证明、ABI及预算见 `MATH_ABI_AND_RESOURCE_ZH.md`。
