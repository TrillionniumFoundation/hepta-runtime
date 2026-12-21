# CoreWSP 官方三个固定例子的正常 Colab 复现合同

本合同是 SOURCE_ONLY 准备，正式复现尚未启动。固定官方仓库 `CORE-COgnitive-softwaRE-Labs/corewsp`，commit `996acb066e45753a0e597afefd0709a8b194ee98`。37 个原文件含 25 个 Git 原件和官方 release 的 12 个 fixture 文件；每个文件均保留完整 SHA，Git 原件还验证 Git blob。三个 program、官方 rounds/contract/network、folds、数据、原 summary 和锁定 network 均不改。独立研究 key 为 `wsp601614-corewsp-official-three-fixtures-20261221-v1`。

## 实际计算范围

按 churn、credit_g、blood 固定顺序各调用官方 `rounds.evaluate(full=True)` 一次。每例严格沿原顺序运行：五次以另四折为输入的 build，每次紧接该 held-out 折的 forward；全部五次 forward 完成后执行五折 AUC 和 pooled AUC；最后以全部 development 行 build 一次。总量为 3 evaluate、18 build、15 forward、18 AUC；原 mean-fold 归约三次。原数据为 3333、667、499 行，留出总行数 4499，build 行次总数 22495。官方 folds 原字绑定，没有重新划分。

包装器在同一进程中透明转发原 load_program/load_task/run_build/forward/auc；每个原函数只按对应调用转发一次。build delegate 的真实开始和返回，与外围 run_build 的开始和返回分别计数；写入 before 调用事件不被当作实际函数已经执行的证明。官方 run_build 的 `X.copy()/y.copy()`、原静态检查和 network.check 保持原语义。异常停止，保留当前前缀，不重复该调用。每例固定参数比较失败不会改变后续两个例子的计算计划。

每次 build 返回的完整模型通过官方 `to_npz` 保存，合计 18 次；随后逐个读取已保存 NPZ，验证成员集合、完整权重/偏置原字、形状和原 preprocessing JSON 文本，合计 18 次序列化 readback。三个官方 locked network 只通过原 from_npz 加载和比较，加载 3 次、额外 forward 为 0。模型序列化不是新 build。15 个 fold score 各保留实际 ndarray 原字；3 个 OOF 按原 folds 逐字核对同一次返回的 fold 输出。

本次不是重新生成程序的 Agent 优化，也不运行原 fixture 生成器、OpenML 下载、bootstrap、其他 benchmark、梯度训练或 HIA。18 次构造仍是实际新增计算；梯度步数为零不表示计算成本为零。

## 对照的含义

每个例子逐项比较五个 fold AUC、mean-fold AUC 和 pooled AUC。全 development 模型比较所有层的形状、完整 W/b F64 原字、前处理的键/类型/列表顺序、所有数值以及原 size 字典。同时分别报告严格原字相等和预定绝对误差 `1e-12`。容差结果不得改写为位同；ZIP 压缩容器本身不要求与官方容器原字相等，实际新容器全部保留。

前处理比较采用解析后的 JSON 语义；不声称原 JSON 字面拼写相同。数值字段按 F64 字和绝对误差比较；非数值结构必须相同。官方 summary 的 flags 和 ok 原样记录、flags equality 单独报告；`reproduction_within_abs_tolerance` 仅表示已完成的 AUC 与完整模型对照，不把该字段升级为所有历史元数据都相同。科学数值不一致仍可得到完整的功能执行结果。完整论文 30 任务复现、重新运行 GPT 生成程序、同算力梯度基线和生产适用性均为 false。

官方 summary 中的历史计时不作为速度指标。新增包装的原 CV timer 包含证据 I/O，run_build_inclusive 包含 build；模型序列化/readback、forward、AUC、比较分别记账，最后保留整个 worker/entry/source CPU 与 wall。包含关系明确，不将这些时间简单相加，不宣称比作者原环境更快。

## 实际依赖来源和环境门

新的正常 Colab 元数据任务已经成功完成、收集并正常释放：Python 3.13.18，NumPy 2.4.6、Pandas 2.2.3、SciPy 1.16.3、PyArrow 23.0.1、threadpoolctl 3.8.0。原 metadata profile、两份官方 attestation、控制器 plan/execute/collect/terminal/release 原件均独立保全。该任务的科学 import/build/forward/AUC 为零；不能由安装元数据推断科学 ABI 或 1 GiB 内存一定可用。

新科学进程必须在科学 import 前重新核对完整 Python 文件和版本、五个分发包的完整 METADATA/WHEEL/RECORD 值，以及 profile 的实际 rlimits、affinity 和 nice；若 provider 换环境后不相符，在目标调用前拒绝。之后设置 BLAS/OpenMP 单线程，Arrow CPU/IO 各一线程，记录已加载模块和线程库的完整文件 SHA；全部选中镜像的 I/O 总上界 1 GiB、单件 256 MiB、最多 32 件。前后 profile 再核同一镜像与元数据。该选集不是整个 OS 依赖闭包，RECORD 也不作为签名。平台元数据使用 os.uname，不调用可能派生外部 uname 的 platform.platform。hash seed 仅记录观察值，没有在已启动解释器中声称改变 hash seed。

## 正常执行和资源

普通 hepta-compute Colab private-inputs-v1，独立新 request/key；root 唯一批准和派发。科学 child 的 CPU soft/hard 为 45/46 秒，wall 为正常 provider 父监督的 60 秒，AS=1 GiB、单文件 FSIZE=4 MiB、NOFILE=64、CORE=0、单 affinity CPU、nice=15。普通控制器 ROG 使用 CPUQuota=100%、MemoryMax=768 MiB、timeout=600 秒，运输控制器预算不是科学预算扩展。source/entry 在同一受限 child 内运行，不新建子进程，也不自称独立 wall watchdog。未设置 NPROC=0；Arrow/BLAS 的有限线程配置是实际验收项。

小输入采用两个普通 private 文件：OFFICIAL_INPUTS.zip 和 SOURCE_PREPARATION.zip；单件≤4 MiB、总量≤8 MiB、件数≤16，实际大小由最终封套核验。官方原 ZIP 只在 byte_binding 中展开一次；bootstrap 只按原字保存该 ZIP，并展开源码包。没有 target import、fixture forward 或构建预演来估测性能；45/46/60 上限是否足够仅由正式运行确定。失败和 UNKNOWN 保留原 key 对账，不自动执行第二次或换场地补结果。

## 完整输出和失败保全

45 个逻辑对象：18 完整模型每件≤1 MiB；15 fold logits 和 3 OOF 每件≤32768 B；3 case SUMMARY 每件≤64 KiB；3 COMPARISON 每件≤256 KiB；INPUT_BINDING、前后 PROFILE 各≤128 KiB。合计原字上界 20,840,448 B。

这些原字按顺序写入 6 个不超过 4 MiB 的分片，每件额外固定头 32 B。INDEX≤512 KiB、EVENTS≤256 KiB、RESULT≤256 KiB；ENTRY_BEFORE、ENTRY_RESULT、CLOUD_BEFORE、CLOUD_SOURCE_RESULT 各≤128 KiB。科学和源码元数据总上界 22,413,504 B；另为两份正常 provider attestation 预留 131,072 B，合计 22,544,576 B。使用 24 MiB 内部封套和 32 MiB 正常 collect，上界不依赖压缩率。13 个显式 artifact，加两份官方 attestation，共 15 件。

每个逻辑对象只可写一次，记录完整长度/SHA/偏移；部分 write/fsync 失败将原始流或事件流永久标记为 poisoned，禁止在同流继续。未索引尾部作为部分原件保留，不冒称模型完成。finish 回读全部分片、事件和完整对象；worker 还必须检查无缺件、无 poisoned、无 close_errors，INDEX 成功且实际计数完整，才可完成。仅原字流回读不能证明科学成功。

source 收集阶段对已存在的部分原件只读、不覆盖。若声明路径缺失且工作目录已成功创建，可 create-only 写小的 `hepta.missing-original.v1` 标记，明示不是科学输出；任何 marker 都令 source 完成状态为 false。源代码/输入前检失败到工作目录还未创建时，只能由正常 provider 的原日志/终态保留该事实，不虚构结果。OS 硬限制中止可能阻止 finally；此时同身份对账原前缀，不重试、不声称完整。此设计没有故障注入或进程异常实验。

## 最终验收层次

必须联合官方输入 attestation、实际资源 attestation、正常 provider/控制器终态、源码/entry/worker 完整结果、45 原字对象及真实计数。独立保留 transport failure、执行 failure、数值 comparison negative 和成功四类事实。任何源字段或调用者布尔都不能代替同次原件。Library 包与 Git 报告保留全部 scope/成本限制；本合同不改变 Pocket4、生产 owner、live MCP profile 或任何旧 UNKNOWN 对象。
