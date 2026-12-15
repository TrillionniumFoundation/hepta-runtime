# 固定单类标签的 66 次原生 Q32 DAG 核验

本目录是独立 source_v1；准备期间未读真实数组、未导入或执行 Python/AST、未调用 native、模型、求解器、主机或 provider，未构建新镜像。现有 cached-PDI、observable 审计和 LP/PG 方案保持原样。本包不含执行结果。

## 固定问题与输入

只有原先已选定的单类标签程序：iid_00 的第 245 个源状态，tick 5，将 REPAIR(3) 改为 WAIT(1)。其余 15,065 个状态保持 A 标签。读取先前真实证据中已冻结的 WITNESS_CERTIFICATE 和 SELECTED_LABEL_PLAN；两个整文件 SHA 固定在协议中，不重选类、动作、参数或 seed。程序重新核全部 15,066 个源消费视图与该 C 的相等关系，确认全体成员恰为这个状态。它不再次搜索其他候选。

原 PRIVATE_ORIGINALS.zip 固定 26,181,794 B / ab5c1ac70d83e25cd89929823b5d58bf17187dbae47578270d44c69757495a40；原 232 角色 manifest 固定 36,040 B / 037d94152cc565aab52d2a63f8ab8df46555c4a8089bebd6213f6ac616e60a30。读原 6 个全局 public、32 个 world public、128 个 private INPUTS/FORWARD/两 law VALUES，共 166 个逻辑 payload、41,092,689 B。流式 hash 整 ZIP 一次，并检查全部 192 个中央目录条目；只解压这 128 个成员，CRC/SHA 逐件通过，逐世界释放原 JSON。64 个 RISK 成员不解压；没有完整 ZIP 解包。

两个标签文件额外共 47,071 B、2 次读取。两个原 kernel 资格收据额外共 43,088 B、2 次读取。源码、binding、Python ELF、原镜像和本次新产物的 I/O 另列，绝不把它们算入 166 或宣称总磁盘读取只有 41MB。底层 ZipFile 实际 seek/read 字节未逐次计量，明确报告。

所有原状态、合法动作、重复边与零概率边保留，包括原 A 不可达状态、原生 mask=0 的其他合法行和负奖励。raw law 必须恰有 edges、terminal_rewards、posterior、probability_sum_error_max 四键。原浮点诊断不能代替精确归一化检查。父 A、状态次序、mask、原 scores/actions 字节、合法 first-index tie、全部保留 V/d 与原 public 摘要交叉绑定。

## 固定编码

令 K=2^32，价值缩放 S=16。对每条原继续行，先将存储 binary64 概率变为 Fraction，再以整行精确和归一成 P。使用 b=-ΣP_e fee_e；STOP/submit 的 b 直接取原存储 terminal_reward。累计 charges 不二次扣除，也不用 posterior 重新估价。

逐边 g_e=floor(KP_e)，不合并重复后继，不排序，不采用 largest remainder，不把缺失质量重分配。Σg≤K，缺失质量对应零继续价值的隐式 cemetery；即时费用仍按原 P 折叠。R=RN-even(Kb/16) 由精确有理数舍入。所有编码行都必须 |b|≤4 且 |R|≤2^30。失败即保留失败，不能 clamp、改缩放或重试。

每个原状态都编码为 native nonterminal，保留其原本合法动作按 0..5 顺序排列；其余非法继续行必须为空。STOP/submit 是零边动作。每个策略只设置一个 native legal 标记，因此这是固定策略值核，不进行新的 argmax/策略优化。显式保存全局 action row 到原 (state,action) 映射；n≤1024、A≤4096、E≤8192、每状态≤16 行、每行≤64 边由原 API 复核。只有实际所有边满足 child>parent 且 tick_child=tick_parent+1、tick∈0..6，才使用 h=6-tick。Reset 的物理名称不能代替该拓扑条件。

## 证书分层

**A 的全状态保留值。** 先逐行核原 normalized Bellman 残差 b+ΣPV_child−V=0，另核保留 occupancy 的流方程。它们是已知 V/d 上的替代检查，没有重新求解 V 或 d。对 u=V/16 计算 δ=R/K+Σ(g/K)u_child−u。有限 DAG 使 z−u=(I−Q)^−1δ；保守界为 7 max|δ|，其中 7 包括最终零边奖励层。实现使用更紧的逐 tick 有符号包络：每层包括 0 的 δ 最小/最大值；状态自身 δ 加所有未来层界。它不会运行量化值的 host DP。

原核 RN-even 误差单独处理。只有 0<g<K 的乘积可能产生舍入，逐状态 ν=m_inexact/(2K)，加未来层 ν 最大值，并与既有核的 1/131072 界取较小。无正系数的行原生误差为零。每个返回 W_i 的原值区间为
16[W_i/K−U_i−κ_i, W_i/K−L_i+κ_i]。全部 30,132 个 A 状态-law 必须包含原保留精确 V_i。输入量化残差绝不称为原核自身误差。

**两个改变标签的图没有完整精确 V。** h 剩余继续步、M=64 时，原单位半径为
16[(h+1)/(2K)+63h(h+1)/(8K)+64h/(2K)]。
前两项分别来自奖励舍入和逐边 floor 的输入误差；最后项才是同 packet 核舍入。在 h=6 得 8420/K=2105/2^30。零边动作改用实际奖励舍入误差，核误差为零。不生成候选完整 V，不宣称逐态 exact-V containment。只用原 A root+d_A(245)·adv 的既有单反链恒等式独立重核候选 root 标量。

**整数非降与 root 严格增益。** 在 A 的原生整数子值上，以原核的每边 RN-even 次序算改变动作的局部整数优势。因为仅改变一个 DAG 节点，所有更后层返回值须与 A 相等，改变节点的实际整数差须等于该局部优势。非负系数的 RN-even 单调性和既有无溢出界给全态整数非降；实现同时比较两图全部返回值。局部严格正不自动推出 root 严格正，故 root 整数差、原单位配对区间和原图精确优势定理分别报告。区间跨零保留 UNRESOLVED。

## 唯一调用与复用

先完成全部 32 世界、两 law、标签、范围、原残差和 128 个 packet 的准备，再加载原镜像。128 次编码=64 个 A+64 个标签；它们是 host framing，不是 128 次 native。随后原顺序执行 64 个 A，再执行 iid_00 的 learned/independent 两个改变图，总 66。另 62 个标签结果只在原 P/b、原策略、源动作映射以及完整 packet bytes 全相同后复用，不能仅凭量化碰撞判断原问题相等。

改变图在与 A 比较时必须仅两个 legal u64 字段改变：旧 REPAIR 由 1→0，WAIT 由 0→1。其余 packet 字节逐字一致。原图输入和全部返回原始二进制保留；返回 status 为完整 uint64 的十进制和十六进制。原 API 的低 32 位错误码与高 32 位 ABI 错误均不能被截掉。RecordingNative 只包装原 _call，立即保存内存转录；若原 raw() 后置检查抛错，也尽量封存已经返回的完整 status/output。原 API/contract 字节不变。

原镜像固定 48,544 B / 318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5，entry wspndu_q32dag_f10。读取一次原件后逐字复制到新的 private 输出目录；调用既有加载器并在完成后核该副本。没有 compile/link，也不重复原 78 次资格。原资格是 33 valid、43 invalid、2 alias native，加 10 host 拒绝与 66 次参考 DP；这里仅核已有 RESULT/COMPLETE 整文件和连接字段，不重新验证原全部转录。

## 运行与证据信任边界

所有 executor、CPU、原输入路径、现有 CPython3.13.18 ELF SHA、输出目录由单独 ACTUAL_BINDING 指定；provider 必须明写 colab/kaggle/rog/local，不硬编码本地 M 为 Colab。只需 Linux x86_64、64 位 borrowed-byte ABI 与 stdlib；不需 NumPy、GPU或原 BLAS profile。实际镜像不能加载时即失败，禁止现场安装/重建。runtime_identity 区分 HeptaCompute image digest 和 root 观察的 runtime manifest。前者不可由后者假冒；原 NUMERIC_PROFILE 仅是 retained 数据来源，不是本次 H 同一性。

原核证书的信任入口是已审定编译产物和资格收据，不能把“摘要字段相等”冒充又一次 78-call 独立复核。166 个输入的实际完整字节、保留方程、图/标签和本次返回值在本运行重新检查。所有 source/seal、协议和 ACTUAL_BINDING 完整 SHA 先于运行绑定；执行所有者还必须外部保留唯一 request digest、退出码和硬截止回执。

预算：1 CPU、1GiB address space、CPU60s；科学验收90s，持久化收尾 alarm105s，外部 hard120s kill/reap。COMPLETE 明记科学验收时点；不声称 fsync 已在90s内完成。外部异常退出或超时不能被单独 COMPLETE 文件覆盖。输出新固定目录以 mkdir 独占且不删除；逐文件 create-only+fsync，64MiB总 payload、16MiB单文件、1.5MiB公开、128MiB待压缩 JSON 逻辑上界。磁盘拒写或早期异常可能无 FAILURE，owner 日志仍须保留；UNKNOWN 只协调原执行，不变 key/重试。

这是已暴露 32 世界上的有限固定-law expected-value 标签核验。它不证明 Q147 的可实现权重、真实 Actor full-forward、风险/CVaR、新 holdout 泛化、未知法则鲁棒性、一般 Neural Differential Utility，或全 pipeline HIA 化；更不授予 production adoption。

## 可复核源

数学包为 hepta-runtime immutable blob 6551d61cb3fba1a9de7688983b8c50f62b0a9b49，44,126B / a74b938c08e3a51571b0286cac43434ee18792255d4a6ed052282c39ef9da63a。现有 [api.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/d44203fde01204bad3f7db15653630e21a967f1a/examples/wsp_ndu_q32_branch_dag/api.py) 与 [contract.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/d44203fde01204bad3f7db15653630e21a967f1a/examples/wsp_ndu_q32_branch_dag/contract.py) 在本目录逐字复用。没有复制原 full-forward、teacher、求解器或旧95/K适配逻辑。

准备资格只包含源码人工静审和 UTF-8 元数据 SHA/readback；Python syntax/AST、toy、native 与真实图资格在本包交付时均未运行。Root 可在独立所有者中先做静态 syntax 检查；不得把未执行内容写成通过。本协议不申请重复原78-call或旧模型实验。


## v2 环境修订，v1 保留

唯一执行代码差异是精确版本门改为已观察的 CPython3.13.18，并对原有 executable hash 回读再比对冻结的 Colab 路径/字节/SHA。12个其他Python模块、原输入、固定标签、S16、整数核ELF、所有算法/界与66调用预算逐字不变。没有新增科学或资格调用。原source_v1和其manifest54fb8421…保留，尚无v1实际科学执行。

原库是普通借用字节缓冲区C ABI，四参数void*/u64、返回完整u64，不是绑定CPython3.12的扩展模块。实际Linux/x86_64/little64/指针8和binary64门保留；不会因Python版本变化重编译核。Fraction/JSON的保留词与原hash/方程仍在实际运行核查；源码准备未执行这些检查。

已有Colab probe只有平台metadata，且原lease已release；它不证明3.13上的新66 native通过。libpython和glibc记录仅为该probe来源，不声称本runner重核了所有加载库或整个镜像。原78call核收据保持原来源；实际66结果必须另收齐。此v2仍需root单次实际请求，不能重用已释放probe为活跃租约。
