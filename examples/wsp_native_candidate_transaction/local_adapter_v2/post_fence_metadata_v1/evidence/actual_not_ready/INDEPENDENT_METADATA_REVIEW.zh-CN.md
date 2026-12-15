# 新 metadata 实际读回与独立一致性审阅

这次只调用一次 h_read_multiple_files，完整读取原新上下文 8 个 metadata 文件，共 51,319 字节。每件 EOF、字节数、SHA256 都独立重核，版本号保留；这是逐文件观察，不是跨文件原子快照。没有重新提案、activation、native、模型、solver、DP、checkpoint JSON 解码或 NPZ 解码。

## 实际结果与 22 / 27 的区别

实际 PROFILE_NOT_READY 为 8,997 B，SHA 96b51510058891bced01a3aaa0fbacb5d9f834dad037ff49084341294305b225。FEATURE_PIPELINE 为 5,860 B，SHA c95b12d673ab9ed0ab7b210d9ebe033727673b8d2de16fc1fbb9dab78d610c24。OWNER_REGISTRY 为 2,923 B，SHA dbd47c01e72e0d129acc0760f7edbe355b482436be54d507fbfa52ba1e83595c。PROPOSAL_RECEIPT 为 660 B，SHA 62f71877dd5dbb43d4ac962068e780b758cd022e8f8d91f7ff33bf71d03e22eb，明确 status=NOT_READY、claims_reviewed=false。

实际 proof_file_count 是 **27**，不能写成 22 或 ≤22。原冻结请求的字段是 proof_input_file_reads=22，原 prepare_profile.py 的 proof() 共读取 7 个 FIXED 依赖、1 个 INPUT_PINS、7 个历史源/合同、4 个研究源/配置、3 个原始输入，共 22 个完整文件。这 22 项的 sizes 从实际 profile 独立相加，恰好为 receipt 的 **1,236,788 B**。

随后 registry 还登记五个角色：

| 额外角色 | 字节 | 来源 |
|---|---:|---|
| retained_numeric_profile | 89,860 | 已读 Q26 ZIP 内的一个固定 metadata member，单独落盘 |
| adapter_protocol | 2,761 | 前面已读的冻结 protocol，不是新增 proof() 输入读 |
| pipeline | 5,860 | 本次生成并落盘 |
| registry | 2,923 | 本次生成并落盘 |
| review | 475 | 本次生成的尚未批准模板 |

所以 **27 个注册证明条目 = 22 个原始 proof() 输入读 + 5 个新增注册角色**，27 条目声明的总 bytes 是 **1,338,667**。这是两个不同口径；原源代码可检查，不能靠改结果或删掉五项来迎合 22。本审计同时保留原协议和实际 27 条目，不回写旧证据。

本轮另做一次纯 V8 metadata 一致性校验，27 项均 true，具体布尔与全部条目列在 INDEPENDENT_METADATA_AUDIT.json。这个“27 项校验”与“27 个 proof 角色”只是数量碰巧相同，并非 27 次实验。先前一个审阅函数草稿在解析阶段因数字前缀属性名 SyntaxError 而未执行；修正为文字键后才执行一次实际校验，未重复远端读取或任何数值任务。

## Pipeline 语义与审阅边界

九个部件齐全，所有 component binding SHA、code/configuration manifest、scope/generation 与注册身份均重算匹配。两个固定世界是 IID 459 状态和 OOD 545 状态，共 1004；actual current-H SHA 与原冻结 H 不同，旧失败区别仍保留。numeric_profile 明确引用原 WSP32 完整执行与其完整 private runtime SHA，不能换成本轮运行 adapter 的解释器/Numpy profile。

weights 使用完整父 checkpoint artifact/canonical 身份；encoder、preprocessor、projection 使用完整冻结源与配置，未声称能复用一个未经证明的 encoder 子集。固定源码的 joint_task.public_features 明确组合 legacy public36、六个 drive 和 prior distance。legacy_task.public_features 只构造数值因果状态/公开量。joint_deploy.NumpyPolicy.represent/predict 以这些数值、mass 和 bank 进行矩阵运算及 tanh。因此 tokenizer 的 typed NA 在**这一冻结数值推理路径**有源码依据；它不是任意 Hepta 模型都无 tokenizer 的结论。该源码三件均从 private-ci 的固定 commit 5669aa349fde9eb0b6692dbfaa55a1b9897f6e69 只读取得并 SHA 匹配，未执行；本公开包只记录身份，不复制 private 源码。

只有 tokenizer 被标 typed_not_applicable；REVIEW_REQUIRED 的 typed_na_claims 仍为空，claims_reviewed=false，reviewed_components 仍为空，故这些语义尚未变成 root 的批准。profile 仍 NOT_READY；pipeline.authority_granted=false，生产采用仍 false。

身份一致性不能独立证明原每个浮点 logit、H、动作、价值 DP 数学实现都正确。本轮只读的是 8 个实际 metadata 文件，没有重新读取全部 27 项 payload；其完整原数据/源/运行身份依靠已冻结原 pins、已根审原执行，以及这次 producer 的完整读取。没有把 producer 计数或摘要冒充新一次独立模型/逐态验证。下一步原 activate 会再次读取完整 proof 并核哈希，但仍需 root 先明确接受这个受信历史执行边界。

## 新恢复与原 UNKNOWN

TRANSPORT_COMPLETE 28,688 B / 2140329e350c9d79f8786fe64de33c347c0972c505812d7f410ab89399c0aec4，记录 178 个 archive member、14 个 prepared 文件、3 次实际 gate 验证；模型/原生/训练/DP/重建调用均为 0。完整 INPUT_BINDING 与新 context 路径保持原来源身份。恢复的 output counter 在写 TRANSPORT_COMPLETE 和 PROPOSAL_EXEC_INTENT 前截断，源/收据已明确后续增加两条，不把这个中途计数冒称最终文件数。

原 operator 1a276d4f0d9 的 UNKNOWN 没有被这次新上下文改写。实际应用 fence 两文件与目录身份受绑定，只在固定 source、稳定 parent、无外部删除条件下阻止原业务写，不等于 operator retirement 或全系统 quiescence。

## 对 13-call 请求的影响

可以把这次实际六个已产生 metadata 对象的 bytes/SHA 绑定到准备好的 native 前置模板；OPERATOR_REVIEW_APPROVED、PROFILE_READY、activation receipt 和 effect admission 仍不可填写为“已通过”。本包没有生成这两份批准文件、没有 activation、没有 native GO。root 完整审阅以后，沿原 activate 的唯一允许差异构造 READY，再单独冻结 11-controller + 2-patch 请求；仍是一个 pre-COMPLETE 工程故障窗口，不是新科学收益评估。
