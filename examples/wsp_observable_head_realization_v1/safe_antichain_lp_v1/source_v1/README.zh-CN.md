# 固定 tick5 安全见证松弛：一次 Q147 LP

## 状态与目标

这是独立新 source_v1，准备期0数组/LP/前向/DP/原生/构建/主机请求。原固定标签LP的源、对偶和结果不修改。这里不是min-rho任务，不读取其输出；同父A、同本地捕获H49、同147支持和原半径，换成事前定义的更少比较行。

保留完整32世界两固定normalized law的外部目标。T外原A全比较；唯一iid_00/245仍要求WAIT全比较；其他tick5状态只让原A这个安全见证胜过不安全动作。两law原优势均>=0才安全，A必须由全Bellman残差0证明属于集合。不能只凭单law、评分符号或均值摘要判安全。固定/固定比较也先过滤，不能残留已删除的无关标签要求。

## 源码复用及变化

原Q147 source packet为Git blob dd56b848326064d2b20b2c9e778e4db8bfb7be34，它是source-part blob，不是commit。physical_words/lp_proposal/highs_adapter_v2及实际EXECUTION_PROFILE/CACHE_BINDING字节不变；audit_common/view沿原observable审计完整字节。

capture_io只扩大原固定输入选择到166件/128private成员/41,092,689B，原26,181,794B整ZIP另hash一次，无整树解包。原H32文件5,905,872B、32目标标签文件及父A均沿旧SHA。VALUES新增64件，包含原V_A/d_A；原6globals完整绑定goal/source/parent/profile/schedules。每world的raw四键包含probability_sum_error_max。

safe_values逐原边核全部合法图、精确归一化概率、原fee折叠、负值、拓扑，检查全部30,132条Bellman和flow残差。只在tick5计算新优势集合。该文件包含复用的bound_law函数，不包含oracle optimize或任何DP。几何模块先做全类安全过滤，再执行旧同H必要障碍的正确放宽：固定目标WAIT若在同H/同mask/同fixed-terminal另一状态的允许集合之外才构成障碍，不再把所有其他旧标签强留。

## 单次LP与证书

只允许一个原HiGHS h.run，30s内部时间限。signed t无下界，t<=1；原work box、tau1/65536、tiny coefficient数值丢弃规则不变。数值矩阵只提案，精确证书重建原m与全部原H系数。求解状态不是负证明，不调用getDualRay，不读取旧LP解/dual。

同一非负归一化row组合给U(R)=min(1,sum mu*m+R*||sum mu*c||1)。同时报告WORK_R、原序列化盒和精确名义1/16。只有U(1/16)<0才排除这个固定安全见证closed比较域；0<=U<tau只排除uniform-tau内部域。不排除完整安全OR域、不排除真实F64策略或一般NDU修复。

最多编码一个原返回点。原固定work clipping、完整196词/全canonical/非Q与B49回读、真实序列化delta与盒门不变。候选重新计算完整仿射first-index动作，逐态核T外=A、T内属于安全交集、目标=WAIT，不能只凭比较最小值。全部条件通过时用原d_A乘已存优势核64根增益；这不是新价值DP，也不是实际Actor验证。

## 后续实际模型门

本次0原Actor/0新H。参考几何合格只允许另一次根冻结的真实全前向请求；仍须15066完整candidate Actor、同捕获H49词、mask/terminal/mass-bank/所有非Q身份和实际first-index安全门。该后续不含在本LP请求里，不自动启动。

## 成本和失败保全

保留原1CPU/1GiB、CPU120s、科学CPU软110s、inner150s、outer180s；预留原45wall/40CPU再进入30s求解。最多75330行、148列、7457670稀疏条目、1024个精确dual支持、1候选，输出16MiB。新增safe-set算术逐项单列，0价值DP。科学结论结束即时check并记验收时点；外部坏退出或deadline不能被RESULTS覆盖。

独立新输出目录exclusive mkdir、文件create-only+fsync、旧输出不改；失败/未知无自动重试/路线切换。早期profile/目录失败可能没有结果文件，外部请求/退出/部分stdout必须保留。本包没有新运输框架。执行profile沿旧固定local元数据；若需变更路径/profile应先另行封存，不猜当前环境身份。

全部方案仍在已曝光开发集上。安全标签、oracle或数学余量都不能冒称独立泛化、CVaR改善或生产采用。
