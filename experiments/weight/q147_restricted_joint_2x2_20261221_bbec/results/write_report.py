"""Render the public report from the existing public projection only."""
import json
from pathlib import Path
HERE=Path(__file__).resolve().parent
D=json.loads((HERE/'RESULT_SUMMARY.public.json').read_text())
C=json.loads((HERE/'COST_SUMMARY.public.json').read_text())
FITS=['restricted_raw_ridge','restricted_raw_adam','restricted_aligned_ridge','restricted_aligned_adam']
ARMS=['parent','reference_r3','e6']+FITS+['random_'+t+'_'+str(s)for t in ['raw','aligned']for s in [20261221,20261222,20261223]]
LABEL={'parent':'原父/no-op','reference_r3':'R3','e6':'E6','restricted_raw_ridge':'raw / ridge','restricted_raw_adam':'raw / Adam','restricted_aligned_ridge':'aligned / ridge','restricted_aligned_adam':'aligned / Adam'}
def label(a):return LABEL.get(a,a.replace('random_','随机 ').replace('_',' / '))
def fmt(x):return f'{x:.10g}'
def table(head,rows):return '\n'.join(['| '+' | '.join(head)+' |','| '+' | '.join(['---']*len(head))+' |']+['| '+' | '.join(map(str,r))+' |'for r in rows])
parts=[r'''# 固定 Q147：restricted DP 的 raw/aligned × ridge/Adam 实际执行报告

日期：2026-12-21。结论：**四个拟合候选全部拒绝；保留原父模型字节。** 闭式求解降低了各自的回归目标，却没有提高这批世界上的平均决策价值。六个匹配随机对照也全部平均退化。HeptaRuntime 原生 49×49 求解已得到与 NumPy 两个闭式候选完全相同的 147 个 F32 参数；数值实现已核对，候选策略质量仍失败。

这次实际执行覆盖 177 个世界、76,984 个状态、双 execution law、13 个臂。它不是新增未曝光测试：16 个历史 train 世界用于拟合，16 个历史 validation 世界用于准入和选择，145 个**已曝光**世界仅在选择冻结后审计。历史固定保护约束还包含其中 17 个 audit 世界的信息，已在协议中明示。没有使用 Fresh64 调参，也没有以审计结果重选候选。

## 1. 冻结比较实际做了什么

仅修改原父模型 Q1/Q2/Q3 的 `48 hidden + 1 bias`，合计 147 个参数；共享 body、B49 和 core 保持原件。固定动作是 0、4、5，继续动作是 1、2、3。所有臂按原始完整 `4×48` head 运算顺序、mask 和最小合法 index tie 执行，没有以改变 GEMM 形状替代真实 head。

在每个世界、每种 law 中，先用固定 logits 选出当前可达的固定终止动作 \(\bar a(s)\)，令 \(t(s)=q_{\bar a(s)}(s)\)。restricted DP 允许合法继续动作和这个固定终止动作，给出 \(Q_l^\dagger,V_l^\dagger\)。两套目标为

\[
Y^{raw}_{l,s,a}=Q_l^\dagger(s,a),\qquad
Y^{aligned}_{l,s,a}=t(s)+Q_l^\dagger(s,a)-r_l(s,\bar a(s)).
\]

aligned 的意义是把可编辑继续值放回固定终止 score 的标尺；如果逐状态精确实现这些值，比较继续与固定终止动作的次序才与 restricted DP 对齐。这是标尺校正，不是近似回归时的价值改进保证。

每个 action 使用相同的合法训练行与权重，省略非法行；按 world/action 和两 law 均衡。四个拟合臂的目标为

\[
J_t(D)=\tfrac12\sum_{l,w,s,a}\omega_{wsa}
   (\phi(s)^\top(\theta_{0,a}+D_a)-Y^t_{l,s,a})^2
   +\tfrac{10^{-3}}2\|D\|_2^2.
\]

正则项包含 bias。ridge 固定 η=1，没有搜索 λ、步长或其他参数。Gram 先取 `0.5*(G_raw+G_raw.T)` 再加 λI；3 个 Gram/Cholesky 在 raw、aligned 两个闭式臂间共享。Adam 使用同一行目标的真实 F64 backprop，固定 1,000 步、lr=0.01、betas=(0.9,0.999)、eps=1e-8，无最优 epoch 选择。最终统一按 F32 落盘、回读，重算实际目标；四个臂均真正修改全部 147 个词。

闭式路线无需梯度，但使用了 DP 监督、训练世界和学习到的参数。它不等于“没有学习/没有训练数据”。本实验不是完整 LLM 或 Agent 自主理解网络电路的验证，也没有比较 full-body 传统训练。

## 2. 优化目标：闭式解更低，不代表策略更好
''']
rows=[]
for a in FITS:
 x=D['fit_endpoints'][a]
 rows.append([label(a),fmt(x['J_before_storage']),fmt(x['J_after_actual_F32_storage']),fmt(x['actual_delta_L2_squared_display']),x['actual_parameter_changes']])
parts.append(table(['臂','落盘前 J','实际 F32 落盘后 J','实际 Δ 参数平方范数','改变参数词'],rows))
parts.append(r'''
比较 J 只在同一个 target 内有意义。raw 与 aligned 的标签和不可约残差不同，没有把二者的 J 用于跨目标排名。闭式 raw 的实际 J 比 Adam 低约 2.37×10⁻⁶，aligned 低约 5.28×10⁻⁶；这些很小的优化差异没有产生稳定的价值优势。显式行目标与规范化 Gram 二次形式的实际落盘 J 差分别约 2.08×10⁻¹⁷、1.84×10⁻¹⁶；二者不是逐位相同的浮点路径。

### 验证期的四个候选

下面是 16 个 validation 世界、相对当前数值 epoch 原父模型的平均根价值差。所有四个候选均同时触发：原 46,686 项约束失败、原 Fraction 外盒失败、validation 任意状态价值下界失败，以及原结构/路径准入类别失败。实际四臂存在结构谓词失败，required-path 失败计数为零。
''')
rows=[]
for a in FITS:
 x=D['grouped']['validation'];rows.append([label(a),fmt(x['independent'][a]['parent']['mean_display']),fmt(x['learned'][a]['parent']['mean_display']),'拒绝'])
parts.append(table(['臂','independent 平均 ΔV','learned 平均 ΔV','预冻结决定'],rows))
parts.append(r'''
准入要求 validation16 全状态在两 law 下均不低于当前 parent，并满足预先固定的历史 guard。排序为 `min_l(mean_world ΔV_l)`、双 law 平均值、负实际修改范数、名称；没有使用跨目标 J。只有四个拟合候选有选择资格。六个随机对照与 R3/E6 是比较臂，不是临时替换候选。最终冻结 `selected=parent`，此后没有重新选择。

## 3. 完整 177 世界结果：保留所有失败与随机对照

下表均相对当前 epoch 的原父模型。每种 law 的“负根”分母为 177，“负状态”分母为 76,984。精确分数的符号用于判定，表内小数仅用于展示；零值不会按容差吞掉。全部 312 个角色/law/臂/基线组合见 [ALL_ARMS_METRICS.csv](ALL_ARMS_METRICS.csv)。
''')
rows=[]
for a in ARMS:
 i=D['grouped']['all177']['independent'][a]['parent'];l=D['grouped']['all177']['learned'][a]['parent']
 rows.append([label(a),fmt(i['mean_display']),fmt(l['mean_display']),f"{i['negative']} / {l['negative']}",f"{i['negative_states']} / {l['negative_states']}",D['structural']['all177'][a]['action_changes_from_parent']])
parts.append(table(['臂','平均 ΔV independent','平均 ΔV learned','负根 I / L','负状态 I / L','动作变化'],rows))
parts.append(r'''
四个拟合臂优于这些大范数随机方向的平均表现，但均显著低于保留父模型。不能把“比随机损坏小”表述成能力提升。随机方向使用预冻结 PCG64 seeds 20261221/22/23；raw/aligned 同 seed 共用方向，以对应 ridge **实际 F32 修改范数**匹配 F64 方向后再按 F32 落盘，没有二次归一化或选择。

R3 的平均根价值低于 parent，但部分世界/状态优于 parent。parent 的“全状态不低于 R3”仍为假；这与平均值排序不矛盾。E6 在当前 epoch 的全部 76,984 个状态上与 parent 动作相同，双 law 价值、调用次数也相同；E6 原精确 guard 全通过，而 parent 留有原历史失败。这些是不同评价维度，不能互换。

### 2×2 因子比较

以下仍只是这 177 个已曝光世界的成对描述，没有新总体显著性结论或 p 值。raw ridge 的 J 更低但平均价值略差于 raw Adam；aligned ridge 比 aligned Adam 略好。目标对齐在两种优化器下都降低了本次平均价值。
''')
rows=[]
for k in ['raw_ridge_minus_adam','aligned_ridge_minus_adam','ridge_aligned_minus_raw','adam_aligned_minus_raw','interaction']:
 i=D['factorial_2x2']['all177']['independent'][k];l=D['factorial_2x2']['all177']['learned'][k]
 rows.append([k,fmt(i['mean_display']),fmt(l['mean_display']),f"{i['negative']}/{i['zero']}/{i['positive']}"])
parts.append(table(['成对差','independent 平均','learned 平均','I 负/零/正世界'],rows))
parts.append(r'''
## 4. 失败定位：不是 Cholesky/Adam 求解精度问题

### 原保护域与参数中心

ridge 的正则中心是本轮 family parent θ₀；历史 guard、外盒与 R4 的中心是不同的 legacy parent196。R4 按完整 196 维实参数检查，含固定 B49 相对旧中心的非零偏移，不能简写为 `||D||≤4`。本次四臂都通过粗 R4 球，却破坏大量更具体的原保护边界。
''')
rows=[]
for a in ARMS:
 g=D['original_guards'][a]
 rows.append([label(a),g['old_failed_rows'],g['new_failed_rows'],g['outer_box_failed_coordinates'],fmt(g['legacy_full196_radius_squared_display']),'通过'if g['legacy_R4_passed']else'失败'])
parts.append(table(['臂','旧约束失败','新约束失败','外盒越界坐标','完整196旧中心距离²','R4≤16'],rows))
parts.append(r'''
四个拟合候选分别改变约 1.28 万或 1.53 万个动作；它们在 49 个世界出现原结构谓词失败。这次无约束回归目标没有把这些线性 guard、外盒与逐状态价值门纳入求解，因此“更准确地解 J”不能保证安全。原生求解给出相同坏端点，恰好排除了通过换求解器改善该端点质量的解释。

原父模型的新 guard 失败只有一行，最小新 slack 约 −1.399×10⁻⁸；此历史缺陷如实保留。回滚意味着本轮不部署失败修改，不意味着旧 checkpoint 已重新通过所有准入。

### 表示冲突、共同动作与可达上界
''')
rows=[]
for t in ['raw','aligned']:
 x=D['training_representation_aliasing'][t]
 rows.append([t,fmt(x['data_loss_lower_bound_display']),'/'.join(str(a['conflicting_label_groups'])for a in x['action_groups']),'/'.join(str(a['byte_exact_phi_groups'])for a in x['action_groups'])])
parts.append(table(['训练标签','同 φ 任意确定输出的数据损失下界','冲突组 a1/a2/a3','总组 a1/a2/a3'],rows))
parts.append(r'''
这是实际 F64 训练标签和行权重所对应有理数的精确下界，仅涉及数据残差，不包含正则项。aligned 把该下界从约 3.789×10⁻⁴ 降至 1.153×10⁻⁴，减少了可消除的 law/score 标尺冲突，但最终质量仍更差。这个下界只占总回归误差的一小部分，不能由它推断所有失败均由 state aliasing 造成。标签数值不一致本身也不能证明没有共同最优动作。

**独立 postfreeze 分解进一步排除了用冲突组数量直接归因表示丢失的解释。** raw 的同 law 方差下界仅为 2.0351118805×10⁻³⁴，aligned 仅为 2.2627442492×10⁻³⁴；该量级处于保存 F64 标签的算术差异水平。总下界几乎全部来自跨 law 的数值目标差异，分别只占 ridge 实际 J 的 1.3453% 与 0.38585%。虽然某些同 law 组的标签在精确比特意义上不同，这些极小差异不是造成显著表示信息丢失的证据。保存的三套 Φ 的数值秩均为 49，正则化 M 的条件数约 4,570–4,892；数值满秩不等于已证明精确秩或足够的策略表达能力。分解与来源见 [POSTFREEZE_MECHANISM_SUMMARY.public.json](POSTFREEZE_MECHANISM_SUMMARY.public.json)。

与数值标签冲突分开，本次已经保存的 restricted DP 动作集合中，**493 个 world-state 对的两 law 最优动作集合不相交**。对于不输入 law、同一状态输出同一动作的策略，这排除了在全部这些状态上同时达到两个单 law 的 V†；它不排除共同安全改进，不证明根价值无改进空间，也不证明某个固定 Q147 参数化的最优性。

每种 law 分别计算的 restricted 上界和固定终止损失如下。上界允许逐状态理想动作，不保证能由同一 Q147 实现，也未施加全部历史保护域，因此不能拿上界当已实现收益。
''')
rows=[]
for law in ['independent','learned']:
 for key,meaning in [('parent_head_space','V† − Vparent'),('terminal_loss','V* − V†')]:
  x=D['oracle_ceilings']['all177'][law][key]
  rows.append([law,meaning,fmt(x['mean_root_display']),x['positive_root_worlds'],x['zero_root_worlds'],x['positive_states'],fmt(x['maximum_state_display'])])
parts.append(table(['law','差值','平均根上界/损失','正根世界','零根世界','正状态','最大状态差'],rows))
parts.append(r'''
此前 319 状态单世界的根 Q147 空间只有精确 2⁻⁵⁷；这里完整 177 支持域的平均单 law 头部空间约 0.1149/0.1096，不能从单世界推到总体无空间。固定终止排序也造成独立的结构损失。优先问题已从“继续增加梯度步数”转为：在双 law 共同动作可行性、原保护域和可实现表示约束下，如何选择可行参数。未来若做约束求解，必须另立协议；本轮没有根据失败结果追加拟合或搜索。

独立投影还把 1,416 个“根×拟合臂×law”记录分为 160 个角色/动作变化组，终止标签互换为 0，符合固定终止排序。以 raw ridge 的 independent law 为例，继续动作类型切换的 28 个世界对全体均值贡献约 −0.0380603；根动作未变的 115 个世界仍贡献约 −0.0334137，原因范围包含下游策略变化。根动作属于 restricted 最优集合也不保证后续整条策略最优。这是对既有值的描述性分组，不能当作额外干预实验或独立因果归因；完整表在 [ROOT_MECHANISM_GROUPS.csv](ROOT_MECHANISM_GROUPS.csv)。投影总 CPU/wall 为 3.507747 / 3.570429625 秒，0 新拟合、0 新 Actor、0 新 DP，选择未改。

## 5. 原生实现资格与实际成本

原生 HIA 49×49、1 RHS 内核独立读取冻结的 6 份实际矩阵/RHS。6/6 调用通过，raw 与 aligned 各自完整 147 F32 词与既有 NumPy 端点逐字相同。最大 scaled backward error∞ 为 1.317×10⁻¹⁷，相对已保存 NumPy 方向最大∞误差为 5.377×10⁻¹⁴。这次核对不读取 audit/test、不做 Actor forward、不训练、不生成额外选择候选。

主科学子进程总 CPU 为 340.057555 秒，外层 wall 为 343.781365 秒；上限为 900 CPU / 1800 wall 秒，无超时、无重试。下表是明确命名块的实际时间，不含所有 IO、序列化和诊断余项。完整逐臂/共享成本见 [ALL_ARMS_COSTS.csv](ALL_ARMS_COSTS.csv)，逐阶段计数见 [COST_SUMMARY.public.json](COST_SUMMARY.public.json)。
''')
rows=[]
for x in C['rows']:
 if x['stage']=='FIT':rows.append([x['block']+(' / '+x['target']if x['target']else''),fmt(x['CPU_seconds']),fmt(x['wall_seconds']),x['blocks']])
parts.append(table(['FIT 命名块','观测 CPU 秒','观测 wall 秒','次数'],rows))
parts.append(r'''
raw 闭式块 CPU 观测值为 `0.0`，其 wall 约 0.001514 秒；这是计时分辨率下的读数，绝不表示没有成本。aligned 闭式块 wall 约 0.002082 秒。shared Gram/Cholesky 是 ridge 特有准备成本，不能算成 Adam 的必需步骤。H/DP 标签准备是方法共同需要的成本；alias 精确诊断、完整 guard 和多臂审计又是研究开销。不能仅用 solver 块除以 Adam 块宣称端到端倍数加速。

原生 6 例的完整比较 CPU/wall 另记 0.225362498 / 0.240839908 秒，包含实现核对工作；它不是新的模型质量实验，也不能与上述 NumPy 单独 solve 块直接作为端到端速度对照。

## 6. 报告层失败与恢复没有掩盖科学失败

原进程在完成 FIT、VALIDATION、AUDIT 与 177 世界原父完整 Actor 绑定后，生成总汇时触发 Python 3.12 默认 4,300 十进制位字符串限制。失败位置仅为 `str(sum(Fraction(...))/n)`；逐世界动作、精确值、负例、选择、成本已全部保存。原进程 returncode=1、stderr、`REPLAY_FAILED.json` 和原目录均保留，没有写成一次无错误成功。

根代理单独审阅并执行只读报告恢复：复制 5 个已冻结报告输入到 `report_recovery_v1`，把展示上限设为有界 50,000，再调用未改的 summarize。恢复 CPU/wall 为 3.516491578 / 3.533660933 秒；0 fit、0 Actor、0 DP、0 teacher、0 选择变化，未导入 NumPy/Torch。恢复的 RESULT SHA-256 是 `466c45fde485d0f7be024ca466619328ba028a356ca475c2edc4ba4180bea14f`。

本公开投影也仅从这些保存的 JSON 取数；来源、输出与成本见 [PROJECTION_RECEIPT.json](PROJECTION_RECEIPT.json)。本轮当前 H48 和固定输出与历史缓存逐词比较均无漂移，但三基线仍全部在当前 epoch 重新计算原 head/动作/两 law DP，没有把新候选直接减旧缓存值。

## 7. NDU、回滚与仍未完成的范围

NDU 要比较完整调用路径：

\[
\Delta V_l-c_{candidate}N_{candidate,l}
+c_{parent}N_{parent,l}-C_{offline}/M.
\]

世界任务费用已经计入 V，调用费用是另一个成本项；相同每调用价格时应使用 `ΔV − c·ΔN`。四个拟合候选平均调用次数都比 parent 多，且平均 ΔV 已为负，因此在相同非负调用单价和非负离线摊销下，这个平均比较只会进一步变差。六个随机对照的调用方向不同，不能把它们都概括成调用增加。

调用价格、owner、generation 与摊销 M 尚未注册，所以没有生产 NDU 或实盘收益认证。选中 parent 的完整 Actor 绑定通过、当前结构谓词通过，但历史 guard 未全过，且 parent 不满足相对 R3 的全状态值下界。`production_NDU_or_deployment_admitted=false`。候选模型与生产 checkpoint 分离，失败回滚指向原父字节。

这次闭合了“真实固定 H/Q147 的完整 2×2 执行、同目标真实 backprop 对照、全部负例保存、原生 147 F32 身份和自动拒绝失败修改”的证据链。它没有闭合“存在可部署的端到端改进”这一目标，也没有证明所有 Q147 编辑不可能。可执行的下一理论方向是对共同安全动作与原保护域显式约束的参数可行性问题，以及在必要时改变表示/引入 law 信息；这些都需要与本次失败端点分开评价。

## 8. 文件与可追溯性

- [RESULT_SUMMARY.public.json](RESULT_SUMMARY.public.json)：13 臂、三基线、四数据角色、双 law 的完整聚合，guard、2×2、alias、上界与来源 SHA。
- [ALL_ARMS_METRICS.csv](ALL_ARMS_METRICS.csv)：312 行统一指标，包含全部随机对照、负根和负状态数量。
- [ALL_ARMS_COSTS.csv](ALL_ARMS_COSTS.csv)：84 行命名成本块；未分摊余项和整进程计时另列。
- [COST_SUMMARY.public.json](COST_SUMMARY.public.json)：整进程、阶段、原生核对、报告恢复及精确计数。
- [INDEPENDENT_Q147_RESULTS_REVIEW_ZH.md](INDEPENDENT_Q147_RESULTS_REVIEW_ZH.md)：独立核对 40 个源码文件、147 个候选冻结文件、5,664 个审计冻结文件，以及 1,000,792 行保存 score 的 mask/tie 和 6,004,752 项保存值配对；无新增科学调用。独立结果核对另计 CPU/wall 28.391220173 / 30.329181793 秒。
- [POSTFREEZE_MECHANISM_SUMMARY.public.json](POSTFREEZE_MECHANISM_SUMMARY.public.json) 与 [ROOT_MECHANISM_GROUPS.csv](ROOT_MECHANISM_GROUPS.csv)：冻结后的 law 分层方差和根动作机制描述，不用于原选择。
- 私有完整包保留原始输入模型/世界/保护源、实际 F32 候选、全部 H/head/动作/有理值、manifest、失败、控制日志与恢复脚本。公开投影不包含模型权重或私有世界原件。

本报告中的事实由对应冻结文件和投影收据直接支持；所有后验机制投影将另列为 postfreeze 分析，不回写原实验与选择。理论、方法与预注册源在执行前已推送隔离研究分支，源提交为 `c9d6e393a23fabfec7113e8857b0a6a95a6cb77a`。
''')
with(HERE/'README.zh.md').open('x',encoding='utf-8')as f:f.write('\n\n'.join(parts).strip()+'\n')
print('report_written')
