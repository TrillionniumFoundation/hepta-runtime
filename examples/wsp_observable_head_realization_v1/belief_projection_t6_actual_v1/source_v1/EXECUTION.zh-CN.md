# CB85 Belief projection：可执行的两阶段冻结包

本包把已冻结的独立 Belief 子电路与 T6 路由组件接到真实原始证据。它只增加原始输入绑定、完整 runner、单 child owner、资源上限与 create-only staging；不改变候选、四模式、15 项资格、主目标、风险门或标签。组件原包的 19 个文件逐字保留，其中原 SOURCE_SEAL.json 以 COMPONENT_ORIGINAL_SOURCE_SEAL.json 保留。原 README、REQUIRED_INPUT_BINDINGS 与 SOURCE_REFERENCES 描述组件冻结时的历史状态；当前可执行绑定以本说明、INPUT_PINS、ROLE_PATHS、EXECUTION_SOURCE_REFERENCES 和新 SOURCE_SEAL 为准。

作者只读取实际捕获 metadata 和既有生产源码，没有读取新 X85 payload，没有导入 Python/NumPy、运行资格、启动 H、训练、模型 forward 或移动 Git ref。QUALIFICATION_EXPECTED.json 是预先声明的确定性预期文本，绝不是声称已经运行的结果。

## 两阶段与唯一请求

1. root 审查并冻结源后，执行独立的字节 staging。它只验证 carrier 整体 SHA、每个文件 SHA、Python AST 和 JSON，随后以 exclusive create 写入新目录。原始模型、样本与任何旧文件均不打开写入；不启动 child，不导入科学模块。
2. root 执行 QUALIFY_REQUEST。一个 owned child 运行原有 15 项纯标量/字节/公式资格；不加载 NumPy，不读取原始输入或模型，不评价候选。实际返回值必须与预期 JSON 的对象和最终字节均相同。通过后产生独立的 COMPLETE/MANIFEST/RESULTS 与 OWNER_RESULT；owner 必须 exit0 且 reaped。
3. root 核验实际资格的完整证据和 H durable terminal 状态，再执行唯一 ACTUAL_REQUEST。资格失败时不能启动实际评价，也不能换 key 自动重试。两个 owner 不会自动互相启动。
4. ACTUAL 读取固定资格产物，并核对该 owner 的 request SHA、阶段、reaped 与 exit0。资格产物的 SHA 事先可计算；运行时间等动态 owner/COMPLETE metadata 在实际执行时稳定读取并记录完整 SHA。这没有留空或伪造一个未来 owner 哈希。

远程基目录固定为 /home/qian-qi/wsp_belief_projection_t6_actual_20261215_5177_v1；source_v1、control 与 preparation 由 staging 新建。资格与实际根分别是 qualification_attempt_v1 与 actual_attempt_v1，只有对应 owner 才新建。所有 H 请求交由 root 串行执行，避免竞争既有 ROG SSH 通路。

## 原始证据闭合

INPUT_PINS 绑定 302 个完整原始角色，共 202,684,069 字节，最大单文件 4,681,441 字节。先一次性完整读入并逐 SHA 核验全部角色，之后才进行模型头评价。其内容包括原 32 个 INPUTS/FORWARD/SUMMARY、H49、实际 X85、原 64 个 VALUES/RISK、完整 parent gzip 及捕获 source/request/owner/COMPLETE/RESULTS/MANIFEST/profile/index 来源链。

实际 X85 来源是原捕获 H1a27b3a378a-10ced-1e608；实际记录为 15,066 次原 predict/represent、738,234 个旧 H49 字全等、1,280,610 个 X85 字。原 RISK 文件路径使用 root 在 H1a27b467c82-10ced-1e667 实读认证的 64 项路径元数据，位于 stage_b_binding_v2/restored/private。VALUES 使用已经存在的 restored/original_archive/private 路径；不能把这两种实际目录混写。

原 world.py 确认 RISK 的实际字段是 root_distributions.A。runner 同时核对 VALUES 的 A actions、normalized value、occupancy，与 SUMMARY 中完整 vector SHA、根值、费用、eta 及 RISK all-state metrics SHA 相互一致。checked_baseline 函数从既有 BANK7 evaluator 逐字复用。原始 posterior 与 terminal_rewards 只进入评价器，从不传给 head 或 T6 路由。

## 固定执行次序

- 保留原 Python 3.12.16、NumPy 2.3.5、OpenBLAS 0.3.30 SkylakeX、CPU0、六项线程环境全为1，并在前后核对完整 numeric profile 与动态库 SHA。
- 构造独立 reference/projected head。全部原 checkpoint 内容不变；新 projected head 仅将 W1 的固定20列写成 +0，b1/W2/b2 与所有保留 W1 字逐一不变。保存两份 34,592 字节头参数以审计；temporary reference 不是部署新增参数。
- 在全部 15,066 个原始 X85 上运行 FORK_IDENTITY；逐行核对旧 H49、六分数、belief、logit，共 858,762 字。同时验证该控制臂 T6 路由与完整旧 A 字及动作一致。
- 在任何候选调用前，完成 64 个 world/law 的 A=A 终端混合。用原 A incoming occupancy 与 stored posterior 完整重建根 CDF，逐有理数核对保留的 root_distributions.A；再核对原根值、费用、eta、terminal charge、所有根风险指标与 reward-roundoff correction。任一不符即停止，候选 head 调用仍为0。
- 封存原4,986个 CB 类/15,066成员及固定 membership SHA，要求 P0(X85) 在同 CB 内逐字相等。失败保存完整 input violation 坐标，不改 nuisance 集合，也不放宽判据。
- 依次完整运行 INPUT_ONLY、WEIGHTS_ONLY、PROJECTED_BELIEF，每模式15,066次 head；全部 hidden48、实际返回 p/z、路由 q6/p/z 和动作写成可复核的二进制。所有状态保留原 Q/STOP；tick<6 的全部分数与动作保持 A；仅 tick6 以 p_B 重写 Call/Put，保留 first-index tie，并实际检查两通道反对称。
- 三候选全部完成后，核对实际 CB hidden/logit/belief。主臂必须逐字 CB 不变；两诊断臂的变化完整报告。该门通过后才进行192个候选 world/law 的终端替换评价。
- 四模式共有256条根记录、256次 calibration、64次前置 A 根重建与192次候选混合。每次混合又精确重建 A 以防适配漂移。没有 alias、早停挑臂或结果导向选择。
- 最后仅对 PROJECTED_BELIEF 的64根应用原冻结主目标和风险门。四组等 world 权重的平均主收益差都非负、至少一组严格正；64根 CVaR5 全不降、负 payoff 概率全不增。ES0 保持报告项。gate=false 是可完整成功计算的负结果，不能转成换候选或自动采用。

总共固定60,264个 head、120,528次 MatMult；每head的两种矩阵形状和 sigmoid 顺序不变。257,447,808 是理论 dense scalar multiply 数，不是测得耗时。原 Actor/represent、梯度、训练、求解器、新状态/世界/seed、价值/风险 DP、occupancy solver 都为0。

## 资源、失败保留与回滚

资格：单CPU、256MiB、科学10秒、CPU10/11秒、child alarm13秒、owner wait15秒、reap2秒、H20秒。实际：单CPU、1GiB、科学240秒、CPU250/255秒、child alarm260秒、owner wait270秒、reap3秒、H280秒。这些是保守上限，不是把任务包装成耗时实验。逐循环科学预算检查在最终结果接纳前截止；留出的余量用于落盘和收尾。单输出16MiB、总输出128MiB、开跑前空闲空间至少512MiB。

owner 只启动一个 direct child，使用独立进程组；只可 kill 自己的组并有限等待 reap。若不能确认回收，OWNER_RESULT 为失败或 indeterminate，不能声明成功。H 外层有同等内存、单CPU与有限 wall 限制；root 仍必须核对实际 H durable terminal 和 OWNER_RESULT。失败保存 FAILURE、已写私有产物、stdout/stderr 和 owner 结果，不删除、不重试、不覆写。

本次不是修改正在训练的模型。原完整 checkpoint、原 Q 路由、原图与原输入均没有写句柄。被评价的是独立新 Belief 子电路加 T6 路由；失败后的动作是整体弃用该新分支及其路由定义，原模型没有需要恢复的参数变更。原 GRAPH_EDIT_CONTRACT 仍是未来 HIA graph/weights 事务设计，不能宣称本 runner 已实现或验证了生产级原生事务。

## 结论范围

只有实际证据能说明这次固定开发集上的质量。即使通过，也只是已曝光32个原 world、两种原固定 law 的开发证据，没有新 holdout 或独立状态样本的主张。raw branch 的全部状态 CB 不变，与只在 T6 替换的 routed belief 分别报告；不称为全状态 belief 修复。新增结构、960个 W1 强制坐标与 T6 policy 变化必须分别计成本。不是原完整网络的纯一词编辑，也没有比较传统训练；训练比较需另行冻结同架构预算、目标和数据拆分。

冻结组件中的 H49 全秩障碍仍只限制原固定 hidden 上的 affine readout；这个分支改变输入依赖，因此不把该局部限制误称为整体不可能。Call/Put 的反对称检查不等于具有零点原子的严格阈值物理镜像互补；原15项资格保留零原子修正与双 law 不可同时精确校准的数学例证。新 runner 对两个原 law 的 posterior 冲突只作评价后诊断，不反馈候选。
