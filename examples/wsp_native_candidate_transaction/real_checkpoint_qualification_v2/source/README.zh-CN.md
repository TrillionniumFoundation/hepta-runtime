# 真实保留证据接线：HIA 离线候选事务资格 v2

本目录把已构建的 HIA 状态机接到实际 fit53 模型和完整执行证据。它是一次尚待授权执行的工程资格，不是新模型实验、最优权重规划器或生产发布。

## 三个固定路径

| 路径 | 实际参数与科学来源 | 新事务的预期结果 |
|---|---|---|
| Q26 PASS | 原 A→Q26，147 个 Q 词；WSP32 当前 profile 下完整 1,004 状态、两 law 与原 native margin 证据 | 三门通过后 `ACCEPTED_LOCAL`，仅返回隔离候选 |
| B35 FAIL | 同一 A→四臂 B35，49 个 Belief 词；完整当前 profile 前向与四组 normalized exact value 证据 | 新冻结的全状态价值不降规则拒绝，再实际 HIA inverse 与整 gzip 恢复 |
| 缺 objective ERROR | 同 Q26 真 checkpoint；只从第三门 bundle 移除预声明必需的 objective 文件，manifest 不变 | 第三门 `ERROR`，实际 inverse、完整 canonical、原始 gzip 字节均恢复 |

B35 规则是在其测量结果已知后冻结的**离线流程重放规则**。四臂原状态 `measurement_complete` 保持原样，不倒写成预注册 adoption gate。它的 51/24/49/47 个负 state×law 项是原测量，不是本轮新评分；不把它们相加称为独立状态。WSP22 原失败结论不变，只从本轮 fixture 选择中移除，原 v1 提案保留。

Q26 沿用 WSP32 `c543b3ae…` 当前 profile 合同：全部 Q/terminal margin、完整原 predict、tie、动作、terminal words、完整固定两 law 价值和范数/box。WSP26 的 candidate/law/objective 血统与旧 H 记录明确保留；WSP32 当前 H 与旧 H 不同，旧 WSP28 失败没有被改成通过。B35 与 Q26 的目标 recipe 各自绑定，不能把 Q26 的 norm/box 强加给 B35 后声称只因价值失败。

## 证据所有权和信任边界

`retained_authority.py` 校验两份原完整 ZIP（20+28 个成员）、全部 CRC/whole SHA、精确成员白名单、original protocol/source、manifest/COMPLETE/transport 链、固定 world/law/profile/H、实际候选身份和全支持计数。原科学源码按冻结 hash 随 source bundle 保留；历史模型及 law 的传递来源由原 executor 的精确 commit/hash 映射绑定，验证器不导入这些源码。

科学真实性仍明确依赖**原已审执行者及其保留的完整记录**。Hash 不是签名，宿主 Python 不是敌对调用者的权限沙箱。本轮没有重新运行 1,004 状态模型、没有独立重算逐态 Bellman 值，也不将读过几个摘要字段称为新科学证明。新的 owner 只能解释其完整锁定来源；用户填写替代 metric、未知执行状态、缺失成员、错误父本、不同 profile 或不同目标都不能得到 PASS。

参数与持久化部分则在本轮实际核验：真实原生写入输出的全部 196 个词、真实稀疏支持、完整 canonical 重构、完整 gzip 落盘回读。失败时先真正调用原已资格 HIA word inverse，再由宿主复制之前保留的完整 A gzip 字节，重新读回 whole SHA 和全部字节；绝不把重新压缩当作原 artifact 恢复。

HIA 执行 phase/sequence/opaque digest/gate/receipt 顺序与参数 patch/inverse。JSON、gzip、SHA、科学证据解释、磁盘 IO、进程限制和 source authentication 在宿主 Python。现有 Rust 生命周期未被改写或冒称 HIA；无 live pointer、无 production adoption、无持久 CAS/断电原子保证。`ACCEPTED_LOCAL` 的含义仅是这个注册 recipe 与这组旧证据允许保留隔离 artifact。

## 分阶段成本

准备阶段只读 4 个原输入：A gzip 162,370 B、Q26 gzip 162,369 B、WSP32 ZIP 606,632 B、四臂 ZIP 1,188,391 B，总计 2,119,762 B；首读与末尾复核各一次，共 4,239,524 B。另读固定 source bundle、协议和小型回执。两 ZIP 各一次完整 byte authentication 共 48 个成员；源 bundle 在两个 authority 中分别认证。只 decode A/Q26/B35 三个 checkpoint，绑定 588 个 head words、做两组共 392 个词对比较和 exact stored-word delta；NPZ/价值向量保持 opaque。保存的私有副本是原字节复制，不是新候选搜索或模型执行。

原生资格阶段重新认证准备输出和两份完整原证据，构造三条真实事务。host 对参数/完整 JSON/磁盘文件会重复做 readback，明确不声称“零数据读取”。不重算科学数组、前向、DP、solver、梯度或训练。

正常三路径为 29 次 controller +5 次 patch；14 次 ABI/错误状态拒绝由上述真实 transcript 变体生成；另 1 次 host-only UNKNOWN 拒绝。正常共 48 次 native。为 unexpected acceptance 后显式恢复预留每例≤11 controller/2 patch，总上限 47 controller+6 patch=53。每次原生调用前 durable ledger 写 intent，返回后保存完整三缓冲区字节，失败保留 partial，不自动重试。未知 native 结果只隔离，不猜测成功或尝试未授权重放。

准备和资格各自单 child、1 CPU、256 MiB、CPU 30 s、wall 60 s。前者 native 上限 0；后者必须在准备结果的 `INPUT_BINDING.json` 经根审并固定 SHA 后，才获得独立 GO。14 refusal 与 UNKNOWN 是工程控制，不计为新模型证据。无额外 toy、全量重复测试或 GPU 作业。

## 实际执行接口

`prepare_evidence.py --protocol QUALIFICATION_PROTOCOL.json --protocol-sha256 <fixed> --core <unchanged-core> --input-paths <four-role-map> --authority-sources <fixed-source-zip> --output <fresh-dir>`

准备输出的全部原输入/支持/计划/private artifact 身份进入 `INPUT_BINDING.json`。执行者必须固定它的完整 SHA，再调用 `qualify_real.py` 的同名协议参数，以及 `--controller-target <original-build> --patch-target <exact-original-recovered-image> --prepared <prepared-dir> --binding-sha256 <reviewed> --output <fresh-dir>`。

两个实际命令都要经过单次 `launch_once.py` 的 root-pinned request。这里不会在源码导入时执行资格，也不会自行编译。Controller 原 image 为 `5f0530d4…`；patch 原 image 为 `a84a6279…`。后者丢失后的独立恢复已精确重得同一 27,632-byte 镜像，旧资格保持原记录，新的构建恢复回执另列。
