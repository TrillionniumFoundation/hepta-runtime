# 原生 owner 完整成员评估投影：独立功能与兼容性审查

日期：2026-12-20（America/New_York）。审查类型：独立静态源码审查与最终测试源码读回。本文不替代编译和实际运行收据。

## 结论

**静态审查通过；实际执行是否通过，以单独的构建/定向测试收据为准。**

新增 `cohort::evaluation::complete_subject` 将完整成员、tensor metadata 和编辑索引投影绑定到原 owner 的实际只读读回路径。实现保持原有评估对象和调用者的结构，使用新的显式接口承载附加字段。

审查发现并修复了一处测试兼容性问题：依赖私有真实归档的测试最初没有 ignore 属性，会使默认测试集合要求该私有环境。最终源码已增加明确的 `#[ignore = "requires pinned private archived owner evidence and explicit receipt path"]`；定向执行须显式使用唯一测试名和 `--ignored`。缺少实际归档或 receipt 环境变量仍然硬失败，没有合成正例或静默通过。

本次审查没有运行模型、训练、owner patch/restore 或生产服务，也没有重复执行测试。

## 1. 审查对象及固定身份

原源码基线：`b87cddaffb3afe1d7c9d854a77f9d74af7e6a0d8`。

| 文件 | 字节数 | SHA256 |
| --- | ---: | --- |
| src/mcp/weight_artifact_evaluation.rs | 7,281 | cc58844debb9a613aafa21c3bdf282e5d23ff7bbe75663fdfb7a5b6b1629f206 |
| src/mcp/weight_artifact_cohort.rs | 31,563 | 6711d1caeeb9bae5ea136b2bbe1fd358a981924c7797915078bdb091edc43673 |
| src/mcp/weight_artifact_evaluation_tests.rs，最终修订 | 10,163 | fc9bbaacb666dad6696e3bff698bf0d5d1dda06b70119f10e4441dea8f150f9f |

独立读回并比较了原 cohort Git blob `8454fe4683edeaa9f1b4253d9056806657902ae0` 与实际修改文件。删除新增的63字节 module 声明后，新文件与固定基线全文完全相同。原 EvaluationSubject、v1 schema、read_cohort、restore、重放和原评估入口的函数逻辑没有改动。

最终测试文件与已完整审阅的旧测试源码（SHA256 `c4478de62a7f6a2317e46124551b590344d64f98d1a96a24ddad44eb98a54a24`，10,075字节）相比，删除新增的88字节 ignore 属性行后，全文完全相同。此项通过最终文件实际读回确认。

同时审查的固定基线组件包括：

- weight_tensor.rs，Git blob `a4a131847be73982206123f88eda689aa1606f62`。
- weight_artifact.rs，Git blob `e82c97c9812be29367b25935c64677daa53c70c2`。
- rea_model.rs，Git blob `94c50b2c813a89d5151eb399cf4e9fa6fb85df97`。
- rea_model_parser.rs，Git blob `888c4e27ad58a246c5783b06e0651e5a17b05f6f`。
- weight_reachability、weight_saved_head、weight_q147_kkt 及相关现有测试构造器。

这些身份界定本次审查范围，不等于完整可执行文件、全部编译依赖或生产运行环境的身份。完整源码/构建范围由独立 SOURCE_CLOSURE 收据记录。

## 2. 完整性与功能正确性

### 2.1 明确的新增输出结构

新增 schema 为 `hepta.weight.cohort-complete-evaluation-subject.v1`，其中嵌套原 `hepta.weight.cohort-evaluation-subject.v1`。

旧调用者继续使用原对象；新调用者必须显式调用 complete 接口才能取得完整成员。该实现不能表述为所有既有 MCP 入口已自动升级。

新模块执行原 `evaluation_subject_with_state`、`read_cohort` 和 `open_pinned`，比较多次读回的 artifact/request/source/target/size、五项 identity 及恢复关系，随后进行附加验证。

### 2.2 成员与编辑集合

请求成员与保存 patches 的名称集合必须完整相等，双方均不得重复。成员数量、总编辑数和预算记录数量受原有界限约束。

对每个成员，模块通过实际 retained checkpoint 的 descriptor reader 读取 metadata，再复用原 `weight_tensor::prepare` 重建完整 TensorPatch，与保存 patch 精确比较。这同时绑定 dtype、文件偏移、tensor长度、source大小、完整索引与原/新字节集合。这里只生成核验结构，不修改文件。

原 parser 的 shape 字段确为十进制字符串数组；新输出沿用该精确格式。输出成员按 tensor 名排序，编辑索引来源于原 prepare 的有序、去重核验结果。

### 2.3 retained 文件与原 source 的关系

模块从已保存 patch 构造逆向 changes，复用原 `transform_changes`，并传入 `output=None`。

原 helper 从文件起点流式读取，核对每个目标 word，分别计算 retained 文件及逆向重构源文件的完整 SHA，并返回变化字节数。新模块核对：

1. retained SHA 等于原评估对象的 target SHA。
2. 逆向重构 SHA 等于原 source SHA。
3. 变化字节数等于保存 manifest 的 changed_bytes。
4. 文件前后 metadata 保持一致。

因此无需重新打开历史 request.path，也无需创建补丁或恢复文件。此设计保留有效归档搬迁后的读取能力。

### 2.4 身份与输出边界

原五项模型/请求 identity 原样保留，不能替换成当前读取器或新的 Laya 依赖图身份。当前读取器的源码范围通过独立源码收据声明。

公共评估对象输出完整 tensor metadata、索引和 offset；完整 request edits/saved patches（含字节）仅参与集合 digest。输出没有 expected_hex 或 replacement_hex 字段。

行为评估、scope 准入及 production_eligible 均明确为 false。完整成员读回是后续评估的输入，不是模型质量或部署决定。

## 3. 兼容性

原 CohortManifest、PatchParams wire schema 和 canonical artifact ID 算法未改变。旧 EvaluationSubject 的结构和两个旧测试构造器无需变更。

固定基线的 reachability、saved_head、q147_kkt 消费者读取 typed fields，没有对 EvaluationSubject 的 v1 字符串另作断言。由于旧对象未变化，此次新增接口不会隐式改变其返回字段。

但 saved_head/q147_kkt 的实现身份包含 cohort 源文件。新增 module 声明已经改变该源码身份，因而可能改变这些路径的请求 digest。**不能承诺历史未完成 journal 在新构建中无缝继续。** 本次接口不重写或重放旧 journal；旧归档只读兼容与事务续跑兼容是不同结论。

## 4. 实际测试设计审查

已审阅的唯一归档集成测试设计包括：

- 两份真实历史 artifact，分别为原 patch 和原 restore。
- 每份两个成员、49个编辑元素。
- 精确固定原模型、候选模型及 manifest 字节身份。
- 核对原五身份、shape/dtype/offset/完整索引、恢复关系和逆向 source SHA。
- 四个仅在内存中的不一致 metadata 检查：省略 request member、省略 patch、重复 patch、错误保存索引。
- 测试使用隔离临时 store 复制原有归档，然后调用只读接口；没有新 patch/restore 事务。
- 检查原模型/候选/manifest及隔离副本保持原字节，并检查没有生成 owner journal。
- 最终 receipt 仅输出汇总事实，不含原始权重内容。

这不等于18个 standalone 用例的重跑，不应将两套计数相加来暗示相同运行范围。ignore 仅控制默认测试发现；显式执行仍要求真实输入，缺少输入不能报告通过。

## 5. 本次结果的精确限制

- 预算半径和预算记录数量已绑定；没有重新运行预算 norm 算法。完整集合核验不代表预算算法重新合格。
- `cfg(test)` 下 descriptor reader 调用原 parser 的进程内测试路径；生产隔离 worker 没有在该定向测试中执行。
- 原 historical journal 的链接在测试设计中核对，但完整历史 request digest 没有重算。
- 这个接口多次全文件读回，并增加一次逆向流式核验；没有测出其生产延迟或吞吐量。
- 新完整投影尚未自动接入所有生产消费者，也没有将旧五项 identity 扩充成完整 BehaviorContext。
- 本文静态审查不证明所选测试已经运行。编译失败、资源终止、未启动测试以及实际成功必须在执行收据中分别记录。
- 没有新的 HIA kernel 执行、模型前向、训练、质量提升、自动交易或生产模型发布结论。

## 6. 可发布的准确表述

在另有成功执行收据时，可写：

> 原 owner 的只读归档路径已经执行并取得完整成员投影，原五项身份及旧v1接口保持。该验证没有运行新的模型推理、训练、权重事务或生产服务。

在成功执行收据形成之前，应写：

> 完整成员投影通过独立静态功能与兼容性审查；实际原 owner 定向测试仍待执行收据。
