# 固定 12 个标签、11 个模型的未生成 32 世界验证

## 当前可执行范围

本目录是一个新封存的有限验证程序。当前只读取过既有源码、原件的元数据以及原 truth_transitions.npz 的字节并核对哈希；没有解码该 NPZ、没有读取模型数值、没有运行资格、没有抽种子、生成世界、调用模型或求 DP。所有执行请求仍需绑定实际路径、解释器与数值运行时，随后由本研究已有的管理入口启动。内部根节点审核是本项目的执行顺序，不是向用户再次索要授权。

先前 32 世界已经曝光，不能再称留出集。本次固定一次将来才抽取的 128 位种子，按原生成器产生 16 IID + 16 OOD 公共日程。新日程必须与已经封存的 3376 个物理签名，以及本次其他日程均不同。这个定义仅覆盖已审计的 4160 个来源记录；未收录的外部历史仍未知。开始查看这批结果后，这批日程也成为已曝光数据。

## 固定模型与禁止的后验操作

顺序固定为 A、B4、AXIS0、AXIS1、PG4_RAW、PG_ACCEPTED_A、PG_SUBSET1…6。PG_ACCEPTED_A 是原 PG3 开发流程拒绝两点后返回的 A 别名，不额外运行一次假装独立方法。其余 11 个模型须具备不同的完整 canonical SHA。

五个已有 checkpoint 的原 gzip、canonical 和开发结果均在 MODEL_INPUT_PINS.json 绑定。B4、两条轴端点及原 PG4 不改参数。六个子集按掩码 1…6 从 A 或 PG4 原存储词直接复制 b2[0:3]，不做 delta 加法、不重新优化。mask 位 1/2/4 分别为 WAIT/READ/REPAIR。每个子集在任何种子出现前完成 gzip 首写、全文重读、canonical 和存储词核验。所有非这三个 bias 的内容都必须逐 canonical 字节等于 A，实际二进制64差值须在 R=1/16 盒内。

不能在新结果后改变候选、加入邻点、删除一个失败模型、重抽 seed、替换超出状态上限的世界或改变门。两条轴端点在旧实际 Actor 中各有一个 reference/action 分叉；本验证直接采用原 Actor 输出，不以 reference 动作覆盖。原 PG4 的开发集尾险失败保持原结论；六个子集的留出评价也不是撤销该拒绝。源码准备期间，根节点报告六个子集旧开发集评价也均未通过原风险门（原结果 SHA dff0d5e7e226dea4d0da00d110a33c21b06931c54c87633994fcebff6bbacc17）；本方案仍保留全部六组，不按这份新披露结果删组或改门。

## 四个相互分离的一次性阶段

1. QUALIFY：18 项纯合成准入/算术检查。只使用字面量、Fraction 和二进制词工具；不读真实数据、调用 RNG、模型或 DP。
2. FREEZE：核五个原模型、三个开发结果、既有签名目录及 12 个原源码/数值资产，写六个子集和完整 MODEL_FREEZE、INPUT_BINDING。它不加载 NumPy 或 truth NPZ，也不观察新性能。
3. ENTROPY：在 FREEZE 完整收据经根节点读回、保存后，仅调用一次 secrets.token_bytes(16)，先记 intent，后保存种子原词和来源绑定。此阶段不运行生成器。失败或不确定的种子意图不允许通过另起 key 重抽。
4. EVALUATE：根节点先读回并保存唯一熵收据，再将该具体收据绑定给一次评价。程序核同一预先选择的运行时，原生成器仅调用一次，然后完整评价全部固定模型、世界和两个 law。

每阶段都有独立 create-only run_root 和同一完整 source seal。已完成资格被后续阶段通过 COMPLETE/RESULTS/owner 哈希引用，不重复运行。此程序不会自行从上一阶段启动下一阶段。ROOT_PHASE_REVIEW_TEMPLATE.json 说明根节点审核的确切语义，缺失或空绑定不能生成可执行请求。生产采用始终为 false。

## 生成器与原 Actor 闭包

ORIGINAL_SOURCE_PINS.json 逐文件绑定原 planning、joint task/deploy/law、checked arithmetic、run_head_edit、run_audit、run_compile、原 fresh generator、协议和 truth_transitions.npz。原 run_compile 仅作出处证明，不导入其主程序。

只提取原 generate_schedules 与 schedule_signature 两个函数，函数体不改。新已知集合把 3376 个物理记录作为 known public_train 传入。原两处旧 history reader 被明确绑定为空的补充列表，因为它们已经包含在同一审计目录里；这不是重新读取旧 history 文件，也不是说目录覆盖任意历史。signature 仅剔除 id、packets、packet_sha256，保持原 JSON 数值表示。每个新公共日程在原碰撞检查前先持久化，碰撞直接失败，不 redraw。

原 planning.load_context 仅以非 main 名执行原定义及 truth NPZ 表加载；原训练、优化、reconstruct、compile_own、make_worlds 不调用。原生成器只使用一个 seed 建立 IID/OOD 两个原 RNG 流，版本固定 NumPy 2.3.5。32 个日程恰 192 次原 choice 调用；若生成中断，只报告已观察的调用上下界及保留日程，不声称已完整生成。

Actor 提取原完整 NumpyPolicy、prior_mass 及两个 public_features 定义，保留 predict 中两个原 MatMult。每个模型每状态确实调用完整 predict，包括 representation；不以固定 H affine 分数替代。模型看不到 evaluator law ID、posterior 或 teacher。两个 evaluator law 固定于整个轨迹，分别使用 A 自身表与已封存 independent truth。原 checked arithmetic 用于图的生成；它不替换实际 Actor 的 BLAS。

新世界没有原 A 的已存 forward 可逐词比对，所以此程序不会宣称“新 A 与旧已存输出一致”。它会核本次所有候选与本次 A 的质量/预测 bank、STOP、两个 terminal score 和 belief/logit 存储词完全一致。全部原实际 scores、actions 及图、值、风险分布保存为私有证据。H 不另捕获。

## 经济对象与五个门

主要目标仍为原固定点 law 的 normalized exact stored-reward-minus-stored-fee 根值。先把每个继续行的原概率词转为 Fraction 并精确归一，再倒序计算：

V(s)=r(s,a)（terminal），或 V(s)=sum P(s'|s,a)[V(s')-stored_fee(s,a,s')]。

每个完整轨迹的风险收益按原 posterior Bernoulli +/-1、STOP 0 减 terminal 累计 charges。它与主要目标不是相同的浮点对象。程序保留原 risk.py 的逐态恒等式：

E[risk payoff]=V+E[fee rounding eta]+E[terminal reward rounding correction]-current charges。

每个 split/law 先等权混合 16 个完整根分布，再算 lower 5% CVaR 和 ES0。不能把各世界 CVaR 的平均冒充混合分布 CVaR。主目标则对 64 个根等权。

五门对每个固定候选各自计算：完整证据；64 根均值严格增益；四组主均值不降；四组 CVaR 不降；四组 ES0 不增。个别根和个别状态可下降，不能偷偷增加 all-state Safe 或所有根不降的充分限制。方差、Pr(payoff<0)和个别根差为报告量。A 及其别名没有严格增益，归类为 BASELINE_OR_FIXED_ALIAS，不能算一次方法成功。全部结果保留，不在此留出集选最优模型或自动采用。

固定对照为 B4−PG_ACCEPTED_A、B4−PG4_RAW、AXIS0−PG4_RAW、AXIS1−PG4_RAW、AXIS1−B4。这是固定方法输出的质量检验，搜索成本须连同旧开发训练、12 点筛选、完整轴扫描等各自历史成本另报，不能把训练步骤免费抹掉，也不能把直接编辑的选择成本抹掉。并非相同候选集合或相同 CPU 预算的算法竞赛。

32 个物理世界是观测单位；两个 law 是同世界的相关重复评价。报告 exact 有限样本差，不从这些门推出总体显著性、未知 law、市场利润或生产适用性。

## 有界工作与保留

每世界最多 25000 状态，全批最多 64000；超限失败，不换世界。11 个实际模型最多 704000 次完整 predict。新图最多 64 次。新值 DP 704 次，其中 A 64 次、其余候选 640 次；新风险 DP 同为 704 次；value 状态更新至多 1408000。新基线计算明确计入，不借用旧开发图假装 fresh。

风险每状态 atom≤1458、每 policy/world 保留 atom≤250000、全 mixture 运算项≤88000000；44 个组混合的输入项≤1026432。没有 occupancy、raw-weight 或 float value DP。world-at-a-time 控制内存，失败留下完整已写证据和实际计数。

资源v2详见 PROTOCOL_FROZEN 与 limits.py：EVALUATE 为单 CPU、2 GiB 地址空间、CPU软499秒/硬500秒、科学验收480秒、alarm510秒，原owner等待截止540秒并允许5秒reap，管理层timeout固定600秒。545秒是owner完成验收窗口；最终fsync不因此获得545秒物理硬界，管理层终态和完整原件仍须核验。COMPLETE的持久化位于收尾窗口，不能称fsync保证在480秒前完成。单证据文件≤32MiB、总≤1.5GiB，评价前要求输出分区空余≥2GiB；不提高实际provider的32MiB FSIZE硬界，继承更低限制则拒绝。owner只管理自己的一个child/process group，无自动重试。时间、内存、文件、状态或atom超限均保留唯一种子和已写原件，不换世界、重抽、续扫或扩大资源。

## 执行器与管理入口

优先现有受管理 HeptaCompute Colab，其次受管理 Kaggle；接口出处与实际旧 CLI 见 MANAGED_ROUTE.md。当前未为这个任务查询新可用性、plan、申请租约或上传输入，不能把旧 ROG 数值 profile 称为 Colab 证明。

执行前必须先在选定执行环境取得实际解释器/NumPy/BLAS/threadpool 单线程身份并固定于 FREEZE；它是 root-observed-runtime-manifest，不冒充整个 OCI image。之后 EVALUATE 前后完全比对。NumPy 2.3.5、原 checkpoint 和源码不变；新执行器仍属于新平台评价，不能称与旧开发 BLAS 全域等价。managed job 的具体私有 mount、stdout/产物回收和 timeout 由既有 HeptaCompute 入口约束，未就绪的路径保持 null。若云路由未就绪，只能由根节点在生成前作明确的既有 H 执行器选择，不能在失败科学后自动换机重跑。

## 资格状态

本资源v2的18项资格源码逐字等于v1，但当前v2资格仍NOT_RUN；旧v1实际18项PASS及完整原件保留，不改写其seal或owner。phase_links要求所有阶段同一source seal，因此旧资格不能直接准入v2：根节点需另行批准一次新seal的18项纯资格，再FREEZE/ENTROPY/EVALUATE；这不是重放旧资格任务。当前source-only审查不等同AST、模块导入、资格或实际评价。PG3/轴及任何旧科学实验均不重复。
