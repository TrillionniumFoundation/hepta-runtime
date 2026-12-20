# 公开 car 三臂独立质量评价：执行前准备

## 结论与当前状态

`exp4_fix_car` 比 `exp5_write_from_scratch` 更适合做严格的已训练网络与直接编辑网络成对比较：前者同时公开了完整 PPO 检查点和编辑后的 actor；后者明确没有公开 PPO 检查点。这里已读取固定官方源、核验既存权重文件身份、完成静态依赖清单，并准备评价组件与环境元数据探针。**没有安装依赖、导入 JAX/Kinetix、构造三臂参数、取得新随机种子、运行模型或物理环境。**

本任务将产生一个透明的独立重新评价。作者原 1,024 个 test episode 的随机键、私有 harness 与完整依赖锁未公开，因此不能声称逐回合重放原 1,024/1,024。现有 Hepta 2026-11-04 工作已逐字重建作者的 51 条编辑及逆补丁；那是旧的权重正确性结果，不是本次新增质量结果。

## 固定原始来源与三个臂

作者仓库固定为 [RikiyaT/lm_understand-logs，4d09ba6d](https://github.com/RikiyaT/lm_understand-logs/tree/4d09ba6d6a7e891dd8063974dfe81b3d78e3494f/exp4_fix_car)。物理环境固定为 [FLAIROx/Kinetix，80ee9c29](https://github.com/FLAIROx/Kinetix/tree/80ee9c292837c825cafaf9889323fdcc212efd1b)。完整文件 SHA 与 Git blob 身份分别在本包原始来源清单中。保留两仓库 LICENSE；car 日志、数据、网络按作者 CC BY 4.0 署名，Kinetix 源按原 MIT 许可保留。

| 臂 | 固定输入 | 用途 |
|---|---|---|
| raw_ppo | 原 `ppo_final_seed0.npz` 中 actor 参数，critic 保持原样 | 原已训练终态，不使用训练报告的 best/test 选择点 |
| rounded3sig_noedit | 从原 prompt 的整数×scale 文本恢复；舍入零符号仅取原 PPO | 单独量化显示舍入的影响，不执行任何编辑 |
| edited | 原 `edited_actor.npz` | 评价作者已经给出的直接编辑，不重新让模型选择修改 |

原 PPO 文件为 1,026,498 字节，SHA256 `b0cdbccd5b4751d5a6dc4cb0deb18a036e6d08d71ad34802cea44dd26c6f4d11`，26 个存储数组全部 F32。编辑后文件为 263,158 字节，SHA256 `610d62dbacdb16389f698cdf7d3bf39b185e410b8c6e03a1ac4833768066060a`，14 个 actor 数组全部 F64。不能将存储 dtype 差异隐去。

拟定共同执行口径为 **所有三臂 actor 及原 critic 都使用 F32，JAX x64 关闭、matmul precision=highest、CPU backend**。两个 F64 输入臂必须先明确转换为 F32，保存每一实际执行张量的原字 SHA，然后才冻结种子。原 PPO 已是 F32。这个共同执行口径是本独立实验的选择；不能凭作者仅写了“float32 observation”就推定其私有编辑后 evaluator 使用同一 dtype。

舍入基线沿用已审旧解析器的规则：每一 prompt 数值都须等于 `round(raw_F32 promoted to F64 / scale) * scale`；符号零来自 raw PPO；不从编辑后的目标反推基线。旧 14 份 rounded F64 tensor hash 全部作为构造门。派生到共同 F32 后的实际修改词数、数值修改数、相对范数另行记录，不能直接沿用旧 F64 的 6,073 数值变化数或 6,149 位变化数。作者编辑的相对范数很大，不能将其当作 Hepta 原每层 0.005 / global 0.0025 小预算内已可达的证据。

评价时复用原 `ActorCriticSymbolicRNN.apply` 参数树和原 `MultiDiscreteActionDistribution`。不调用 `model.init`，不进行随机参数初始化或优化。原模型结构为 679→128 ReLU→5×128 tanh→16，actor 共 171,664 参数。critic 留在原参数树，输出不用；编译器可能消除未用的 critic 计算，所以只报告实际逻辑 apply 调用，不能假造原生算子次数。

## 环境、观测与终止语义

使用原 `load_from_json_file` 读固定 `l/h2_car_ramp.json`。该 loader 还按原源码处理 screen size/downscale，并采用默认 max_timesteps；本实验必须核实结果为 256。不得重新手写 JSON→物理状态转换或修正原 loader 的实现细节。每个 episode 从相同原状态开始，环境不自动 reset。

主配置固定 **frame_skip=2、最多 256 个决策 step**；原 level 就是 2，不能误用 `StaticEnvParams` 的默认 1。事前敏感性配置为 frame_skip=1、同样 256 决策 step。后者的物理时间上限减半，因此作为不同时间离散/物理时长的敏感性分析独立报告，不取两者中较好结果冒充主结果，也不事后扩为 512 step。

原 renderer 顺序是 clip 到 [-10,10]，然后 `nan_to_num`；Inf 会先成为 ±10，NaN 才成为 0。不要添加第二层自定义清洗。679 维排列、6 个动作通道 `[3,3,3,3,2,2]`、motor 编码和使用的形状槽全部取原代码。三臂相同的是这些接口、初始状态和随机键编排；策略不同后，动作和后续观测本来就可能不同，不能强迫共享一条轨迹。

每个决策 step 执行该配置数量的物理子步，原 engine 选择**第一个发生终端接触的子步**的奖励/信息。红色优先只适用于同一个子步，不能改成跨整个两子步重新汇总的红色优先。

为保存真实红色/蓝色终止信息，准备代码仅在原 `compute_reward_info` 返回的 info 增加已有 sparse reward 字段；数学原式、状态更新、reward/done/observation 均调用父类。这个元数据扩展必须在独立资格阶段通过原环境逐字 parity，不能未经验证就称为零影响。返回的 distribution logits 按原 distrax 属性记录，不伪称是输出层未归一化 logits。

原 engine 的数值无效检查是 NaN，作者 prompt 非正式描述为任意非有限值。准备组件额外记录 NaN/Inf 标志；如果未来观测到 Inf，整个新事件应作为数值合同失败保留部分结果并停止，不能悄悄把它计成某一臂的普通失败或更改终止规则后继续。红色、蓝色、NaN、时间上限的原始共现标志全部保存；分类优先规则在最终资格合同中固定，不能用 shaped reward 的正负代替成功/失败。

## 0.1 与 0.2 shaping 的处理

固定 level 的 dense_reward_scale 是 0.1，原 prompt 写的是 0.2。主运行保持原 level 0.1，不凭 README 修改物理参数来逼近作者的 mean return。

稀疏接触奖励、done、状态、观测和采样策略都不读取这个 shaping 系数；系数只用于在上述事件确定后增加距离变化奖励。因此，冻结动作/物理轨迹上可以同时计算 0.2 的反事实计分，无需再跑一次物理环境。准备组件记录原 0.1 返回 reward，并按同一 `distance` / `last_distance`、第一步不加项与 `nan_to_num` 规则记录 F32 的 0.2 计分。**后者是本脚本的固定反事实评分，不冒称原私有 harness 的原字 return。**

最终以保存的每步 F32 reward 经固定 host `math.fsum` 汇总；这也不声称复制作者未公开的累计求和次序。成功率是主端点，shaping 只用于解释 mean return 差异。不得以 0.2 return 更好为由选择权重、种子、时域或主配置。

## 种子、样本量、配对与报告

拟固定每个配置 **1,024 个 episode**、三臂、两个配置，总 6,144 个 episode；当前还没有主种子。最终源码/运行画像/派生 F32 参数和根审阅先冻结，再只取得一次新 32-bit master seed。它是新的独立 seed 编排；由于作者原键未公开，不能证明与作者的秘密 episode key 集合严格不交。

固定 key 编排为 `PRNGKey(master)`，episode i 用 `fold_in(master_key,i)`；reset 用 domain 0，动作根用 domain 1，physics 根用 domain 2；第 t 步分别 fold_in(t)。相同 episode/config 下三臂使用相同键，frame_skip 敏感性也复用相同编号。采样调用原六通道 distrax 实现；不换成 argmax 或自制 inverse-CDF。episode 编号固定 0..1023，保留所有 seed，包括重复的动作轨迹。

主比较为主配置的 edited−rounded3sig_noedit 成功率；raw_ppo−rounded 与 edited−raw 完整报告，以分离显示舍入与编辑效果。frame_skip=1 三对比全部报告为敏感性。各臂必须同时报告成功/红色/NaN/Inf/timeout 原始标志、episode length、两种固定 return、资源失败与未完成项。给出每 seed 的 paired 胜/平/负及全部臂指标；原作者结果单列，不并入本实验分母。

可在结果分析中报告预声明的精确二项 McNemar p 值（以两个 discordant counts 为输入）、每臂 Wilson 95%区间，以及配对差的固定 Hoeffding 95%界；它们是统计摘要而非全分布安全证明。只对预声明主对比作主检验；其余不挑最显著者。不使用看过结果后调参、追加 seed 或丢弃不利 episode。

## 调用上限与 HeptaRuntime Colab 路线

质量阶段的逻辑上限：`3×2×1024×256 = 1,572,864` 次 actor apply / 环境 step / 六通道策略采样；物理子步上限 `3×1024×256×(2+1) = 2,359,296`。早停的实际 episode 长度及调用总数单独记录。拟采用每 episode 一个固定 JIT while loop；不把批处理 inactive lane 的填充计算当成不存在。

拟定质量预算：worker CPU 480 秒（hard 481）、owner wall 540 秒、外层 Colab timeout 600 秒；地址空间 4 GiB、RSS 3 GiB、输出 16 MiB，每个文件不超过 8 MiB、启动剩余至少 2 GiB。导入、参数转换、JIT、模型与物理调用全部计入，不只计 steady-state。没有实测证明这套 CPU 预算一定够；若原合同失败就保留失败，不在看到质量后缩小 N 或换 GPU。

先准备独立的零框架导入元数据探针：CPU 15 秒、wall 30 秒、AS 1 GiB、输出 512 KiB。探针只读该新 Colab 实例的 Python ABI 和分发包 METADATA，不调用 GPU，不 import JAX/NumPy，不以另一任务 VM 的版本当实际身份。源码 4.6 KiB，远低于 262,144 字节 source 限制。

随后才能冻结单独 import/语义资格：需要实际包锁/来源、数值文件、原始源码身份、CPU backend、x64 和 matmul 设置。原项目普通导入会遍历 37 个 Kinetix 模块，涉及 15 个非 stdlib 包；即使只用 symbolic，包级 imports 仍使 13 份 PNG texture 在导入时创建 JAX 张量。全部 13 个小资产已经读取并按 Git blob 固定。不能宣称这种 import-only 阶段“零张量操作”，也不删除包级 imports 来伪造最小原环境。静态清单是保守 module-scope 闭包，外部包的传递依赖仍须实际 resolver/metadata 核对。

根侧另一任务刚观察到的 Colab Python 3.13.18/JAX-JAXlib 0.11.1/Flax 0.11.2 只作为参考，不是本任务的新环境读数。JAX 0.11.1 已超出这个 Kinetix commit 声明的 `jax>=0.4.37,<=0.9.0`，也不同于作者的 0.4.38。不能原样认定兼容，更不能冒称原环境复现。若新实例仍相同，应先返回未资格状态；由明确的新合同选择可用的原版本运行环境，或另行申明并资格化现代版本移植。后者仍可做三臂同数值环境的独立比较，但不享有原作者环境等价声明。

本准备不执行 pip/install，不修改 sandbox、FSIZE 或平台合同，不把大于 32 MiB 的依赖包拆分重组来规避单文件限制。Kinetix 37 源/13 小资产与两个原模型本身很小；真正未闭合的是外部依赖及数值语义资格，不是 actor 参数容量。

## 尚未闭合的执行门

1. 新 Colab 实例的只读 metadata 与资源门尚未执行。
2. 作者私有 harness / 原 seed / 完整历史依赖锁缺失；本任务采用独立重评名称，不能消除这个历史限制。
3. 包依赖、原源 ordinary import、CPU 数值画像与 metadata-only info 扩展尚未实际资格化；3个候选 F32 实际张量 hash 尚未构造。
4. 逐回合 owner、最终根 release、一次 seed 获取及完整成本/哈希闭合入口尚未释放。准备模块的 CLI 会拒绝直接运行质量实验。
5. Kinetix 1,024 配对质量、两个 frame_skip 的敏感性与 return 对照仍全部未执行；旧精确编辑/回滚只能作为已有身份依据。

本准备中的所有代码只做静态 AST 检查；唯一已执行的新脚本是读取 Python 源语法的 import 清单，它没有导入任何目标框架或执行环境函数。完整公开来源、数据身份与未执行状态随 Library 包保全。
