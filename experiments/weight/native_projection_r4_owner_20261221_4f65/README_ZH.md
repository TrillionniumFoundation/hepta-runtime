# 已存 e6：原生投影、完整 R4 与 F64 owner 拒绝恢复已接通

**唯一一次实际事务正常完成，并通过保存结果的独立后验。** 原生投影与完整 R4 检查之后，真实 F64 literal gzip owner 写出的整件候选与已评 e6 原字一致；控制器依旧的177组负质量结果拒绝它，随后实际调用 restore，并回读到整件历史 R3 原字。这是一次既存候选的研究功能互操作验证，没有重新优化参数、训练、Actor/head 前向或价值 DP。[执行、后验]

## 一、这次实际接通了什么

此前已分别具备原始 F64 中心与 dyadic128 半径的 F32 盒投影、full196 F64 精确 R4，以及 F64 literal gzip owner。本次没有替换这些内核或旧 patch ABI，而是在独立研究目录中，用固定控制器、完整身份绑定和真实 MCP 路由把它们串在一次已审阅事务中。[协议、源码]

| 阶段 | 实际检查 | 新增原生调用 |
| --- | --- | ---: |
| 原始 Q147 盒 | 原 F64 中心、精确半径、已存 e6 查询；输出保持原147个 F32 字 | 1 |
| 原始 R196 球 | 保留最后49个 F64 字，完整196维差平方和≤16 | 1 |
| F64 owner patch | 实际 planner 输出绑定请求、384字节 header、逐坐标记录、模型与源码身份 | 1 |
| 完整回读与质量 | 实际整件 gzip 等于旧 e6 后，读取原固定177负结果并拒绝 | 0 |
| F64 owner restore | 显式逆请求，完整回读与历史 R3 gzip 原字相同 | 1 |

两次 owner 操作创建两个不可变研究 artifact。没有更新 live checkpoint 或 incumbent 指针。质量判断是控制器对旧结果的复用，不能称 owner 内部原子 NDU 事务，也不能把功能 PASS 写成模型能力提升或生产准入。[执行、后验]

## 二、三个身份与两种几何门

**原始 R196 是几何参考，R3 是历史来源及恢复身份，e6 是唯一复用的旧候选。** 三者没有互换。完整 head 为4行、每行48权重加1偏置；Q147是前三行，最后49个 Belief 参数保留原 F64 字，包含末行偏置。147个候选 F32 字只作精确 widening，不把固定 B49 再量化，也不把 B49 相对原 R 的贡献归零。[协议、数学辅审]

原始坐标半径保持精确值

\[
\eta=\frac{112263146002103006206191890674319089359}{2^{128}}.
\]

e6 本来就是该盒内已保存的 F32 参数，因此这次投影不是新的权重搜索。完整 R4 相对原 R196 判定平方范数≤16；保存的 e6 全196维原精确值为

\[
\frac{123993213208393290813071797559397010777}
{1361129467683753853853498429727072845824}.
\]

owner 原接口另有 source-step 运输门。R3 与 e6 同在原147坐标半径η盒且 B49 相同，故每坐标差≤2η，二者 Q 步长平方≤147(2η)²=588η²。该门采用精确有理数，不替代原 R 坐标盒或完整 R4≤16；两种门分别绑定和验收。[根准入、数学辅审]

历史 R3 自身的两条保护失败没有被隐藏。恢复只是恢复原件身份，不表示 R3 获得生产资格；也没有为方便接通额外要求来源 R3 先通过 e6 的目标保护条件。目标 e6 仍需满足原46686保护与本次原几何门。[协议、执行]

## 三、质量缓存如何避免错误转借

原 e6 的原49谓词为 true，不能把它写成旧49失败。此次拒绝依据是同一已评 e6 在固定177组中，相对 R3 的 `all177_roots_nondecreasing` 和 `all177_states_nondecreasing` 两项均为 false。全部177组均已曝光，原 provider attestation 仍为 false；本次没有生成新的收益估计。[缓存链]

控制器不只比较 Q147。实际 owner 输出的**整件 gzip**必须与原已评 e6 原字相同，才能复用该缓存结果；这同时阻止不同 non-Q/B49、模型 schema、decimal 表示或 gzip 输出被默认为旧模型。旧两条 law 及完整评估协议通过 terminal→parent→envelope→真正执行协议→候选输入的原始身份链绑定。[缓存链、后验]

缓存 envelope 实际绑定的协议是10731字节、SHA256 `436e4600e7549001c39ef023b7a8753a3532cd1b5e5d3f68d6307abf494b3fa2`。另一个10732字节、`b1eca0…` 的兼容副本只有末尾空行差别，仍保留为不同原件，没有把内容相容当作字节身份相同。[缓存链]

因此，任一原几何门、owner 原有准入门或整件身份门失败，流程都会停在该阶段；没有先跳过门槛，再为了演示回滚而继续运行的路径。实际成功路径是在原门全部通过后，控制器据既有负质量结论显式发出 restore。[源码、后验]

## 四、真实执行账本

新的两个 HIA ELF 此前在当前 Linux x86-64 工作区资格；搬到 desktop 之前先做了冻结的6次合成宿主资格，单独记录。此次实际链新增4次 native：box、full196 R4、owner patch、owner restore。总计10次原生调用，合成资格和真实原件互操作不混为一个预算。[宿主、执行]

actual4 正常回执记1次 MCP 启动、6个 RPC 请求，加 initialized 通知共7次 wire send；2次 owner 操作和2次整件 gzip 回读。worker 直接测量的原生计数为2，另2次来自真实 owner 操作与原 native 回执的绑定，独立后验完整检查了这条关系。新参数候选、训练、Actor、head、DP、编译、汇编、盲样本及新质量评估均为0，旧真实候选复用1份。[执行、后验]

Rust 成功路径14次模型 JSON 解析、7次 Q147 source-step norm、1029项平方，是从冻结源码与正常回执推出的计数，**不是额外 instrumentation 的测量值**。它们不包含新 Actor 或新价值 DP。[源码、执行]

| 项目 | 实测 CPU 秒 | 范围说明 |
| --- | ---: | --- |
| actual4 父 wait4 | 4.559579 | 已包含 worker 回收的 MCP 子进程 CPU |
| actual4 父 claim 后自身 | 0.010454184 | 不含 claim 前的固定文件 hash；不能称全部准备成本 |
| worker 增量 | 1.182164174 | 已在 wait4 范围内，不再累加 |
| worker 回收的 MCP 子进程 | 3.276404 | 已在父 wait4 范围内，不再累加 |
| actual4 独立后验两版合计 | 0.470415731 | 只读保存结果，无 native/model/norm 重算 |
| 6次合成宿主资格 wait4 | 0.348727 | 该次父自身 CPU 未测，不能冒称总 CPU |
| 宿主资格后验成功版 | 0.032647432 | 只核保存的原始缓冲区与终态 |
| 实际输入准备 | 0.076321811 | 既有147字盒参考与精确 widening；0新完整范数 |
| 合成控制自 CPU / fake 子树 | 0.068703599 / 0.650472 | 纯控制生命周期、schema、绑定检查 |
| 只读原件收集 / 25块汇合核验 | 0.197765478 / 0.097533408 | 运输、归档与 hash；无科学重放 |

actual4 父监督 wall 为5.628541697秒，worker wall为5.478559988秒，正常EOF；无超时、自动重试、剩余进程组或未回收子进程。70 CPU秒是配置预算之和，不是实测成本；120秒等待与5秒收养清理是阈值，不是整个工作流的严格墙钟上界。[执行]

## 五、独立后验与失败保留

最终后验核84个冻结文件、90个实际原件、12份完整 guarded buffers、14112步搜索计数、147字因果链、两份请求与 artifact ID、两个 manifest、14条 owner journal、完整 e6→固定拒绝→完整 R3，以及6请求/7wire/EOF/reap。没有重放原生内核、MCP、模型或范数。[后验]

后验首版误把 `completed_cases` 的177-ID列表当成整数，触发 schema 断言；第二版只修正该读取，保留旧源码、失败回执与差分，未重放科学执行。早先宿主后验也曾把归档根部的部署文件误计为执行目录成员，其失败原件与修订均保留。缓存链准备时发现协议 SHA 不同，也保留两份原字与元数据失败，没有重写历史原件来使绑定通过。[后验、宿主、缓存链]

实际事务结束、90原件取回后，本地共享磁盘曾耗尽并短时离线；原执行和归档一直持久保存在 desktop。之后只恢复了清单与出版操作，没有据此重跑任何执行 key。

## 六、可复核身份与适用范围

| 原件 | 字节 / SHA256 |
| --- | --- |
| 正式协议 | 22613 / `e1c52821ac3b34e58d77057ccecda09379746d14bb660493fbf44a18db1d5d3f` |
| 独立控制前审 | 3575 / `e0f8560bd2be2ca9116fcb86bf687877e0b0aa33b11a02f54572c5f82c27c341` |
| 数学/源码辅审 | 5845 / `7478d493ea9ff1ec1db015b727ede213e4489c799febb9c9b3b1fac5e20027a5` |
| worker RESULT | 2744 / `8d4763a61aa0217f300f72ec12404d77c3df464a2b3a30148e51dc44c682851a` |
| 最终独立后验 | 3245 / `0ae0dce9f81be7e6e0b6da04f4cf35f831ff37022d781e69a1e3841a41c61696` |
| 完整执行运输归档 | 1636509 / `bb1724334a1b1d133d92fb1abbc33892e0a8247f910500ae9e23239a17d4367f` |
| 候选整件 e6 | 162017 / `e6e85fcf88331ac130ac08ca2cd0afcf1482d8526abd6542664ee71360de7de4` |
| 恢复整件 R3 | 162023 / `90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff` |

唯一 actual key 为 `wsp4f65-e6-native-owner-existing-20261221-v1`。真实 Runtime ELF 为122730080字节、SHA256 `84a727e0aaba7f75749e8241ecee43ccec3bec1d3e044b319ab288d3c70c92ec`，来源 commit `482d393f9ff737e76080cdcb25a6629f0852a3ce`；复用 target 外已有不可变原件，没有重建或占用活动 Rust 缓存。[协议、源码]

本项证明这一次固定研究事务的实际接线、完整回读及拒绝恢复。它不证明一般 Agent 已能识别任意内部电路、规划全局最优权重修改、获得新的 OOS 收益，或把质量门原子化封装进 owner。新的科学候选仍须有同域目标、清楚的数据曝光与成本、原保护及NDU验收；不能用本次功能 PASS 覆盖被拒绝 e6 的原负结果。

### 证据路径

本报告引用以下原件，完整归档保持原字与相对目录关系：

* **[协议、源码]** `native_projection_r4_owner_preparation/frozen/PROTOCOL_FROZEN.json`、`actual_worker.py`、`source/actual_binding.py`、`source/owner_binding.py`、`source/actual_control.py` 及其全部84个 pins。
* **[执行]** `native_projection_r4_owner_preparation/actual_received/extracted/execution_v1/LAUNCH_RESULT.json`、`worker/RESULT.json` 与90个原文件的 manifest。
* **[后验]** `pocket4_audit/native_owner_actual4_review/postexecution/independent_posterior_v2/INDEPENDENT_EXECUTION_REVIEW.json`，并保留该审查目录的前审、首版失败、两个检查源码及中文报告。
* **[宿主]** `native_projection_r4_owner_preparation/host_received` 与 `pocket4_audit/native_owner_host_review`，含6次新宿主合成资格及保存结果审查。
* **[数学辅审]** `neuron_audit/actual4_aux_review/INDEPENDENT_SOURCE_MATH_REVIEW.json`。
* **[根准入]** `owner_inputs/native_owner_actual4_root_review/ROOT_ADMISSION.json`。
* **[缓存链]** `neuron_audit/cached_e6_quality_binding_aux` 与 `actual_received/extracted/execution_v1/worker/CACHED_VALUE_BINDING.json`、`CACHED_QUALITY_REJECTION.json`。
