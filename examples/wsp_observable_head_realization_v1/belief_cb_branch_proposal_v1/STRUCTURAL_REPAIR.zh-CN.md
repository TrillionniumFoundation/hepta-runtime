# Belief 结构修复：保留 Q，隔离合法信息分支

本文件仅为源码级设计；0新forward、数组扫描、DP、训练、候选或留出数据生成。

## 两项不同的限制

固定 H 的同 CB 差分 D 在48个非bias列上满秩，故 Db=0的B49仿射读出必须有hidden权重b=0，bias自由。这仅排除该固定H上的精确非恒定仿射不变读出，不排除近似/量化不变、改变W1、新非线性头或合法分支。

BANK7的4986个CB类全部逐词不变，T6路由仍在一个independent根增加损失概率。唯一非零到达方向翻转在两个law下的posterior位于1/2两侧。不变性与跨law校准是不同要求。

CB-only残差也不足：ell_new(s)=ell_A(s)+r(C(s))时，同CB差仍是ell_A(s)-ell_A(t)。保证不变性须完整替换为g(C)，或明确取消旧nuisance分量。实数上可写residual=g(C)-ell_A，但实际实现宜直接返回g(C)，不能把浮点减加抵消当作逐词证明。

## 原始85维布局

原joint_deploy.py要求public_dimensions=43、head_dimensions=[85,48,4]。non-GRU路径为：

x=concat(public43,mass33,bank9)
h=tanh(W1*x+b1)
out=W2*h+b2

W1是48×85，W2是4×48。out[0:3]为WAIT/READ/REPAIR Q；out[3]经过原clip[-700,700] sigmoid成为Belief。STOP、SUBMIT_0、SUBMIT_1分数为0、1-2p、2p-1。mass在43..75，bank在76..84，bank7为完整x的83。

| 0-based坐标 | 原内容 | CB关系 |
|---|---|---|
| 0 | tick/6 | 保留 |
| 1 | budget/3 | 排除 |
| 2 | elapsed/9 | 原合法状态中由tick和duration决定，保留 |
| 3 | charges | 排除 |
| 4,5,6 | broken、pending标志、剩余pending slots/2 | 排除 |
| 7,8 | last_symbol、last_reliability | 原合法状态中由成功history决定，保留 |
| 9,10,11 | latency_price、repair_price、failure_probability | 排除 |
| 12+4i,13+4i | duration[i]/2、reliability[i] | 保留 |
| 14+4i,15+4i | read_price[i]、read_delay[i]/2 | 排除 |
| 36..41 | 六个drive | 保留 |
| 42 | prior_distance | 保留 |

N={1,3,4,5,6,9,10,11,14,15,18,19,22,23,26,27,30,31,34,35}共20列。“排除”是合法信息键的源级分类，不是每列已单独获因果缺陷证明。预算、费用、传感器状态在保留组中确实变化；其余列的独立因果贡献未另实验。

原non-GRU mass与bank只读取prior_distance、duration、drive、tick以及成功history的observation_tick/observation/reliability。费用、预算、broken、pending、failure_probability不进入它。原initial/from_key/advance保证elapsed和last-symbol字段的关系；未来仍须逐词检查同CB的完整投影输入，不能仅凭源码假设所有记录有效。

## 一项明确结构探针

原Q路径、W1/W2/bias、core tables、prior_mass、confusion和合法mask全部保留。新增Belief私有分支：

1. W1_B复制W1_A，只把20个N列设为+0.0，涉及960个坐标；未扫描权重，不预称960个原字均非零。
2. x_B复制x_A，将同20列规范为+0.0，保留另外65列。这样不靠zero-weight乘积的符号零行为实现输入一致。
3. 使用原tanh、b1、完整4×48 matmul和b2，仅读out_B[3]及原sigmoid。副本前三个Q不参与策略；原Q来自原路径。
4. 第一项未来候选只在tick6用p_B生成提交分数，其他状态动作保持A。p_B可全状态计算以验证分支不变性，但策略使用范围明确限T6。
5. 不根据ood13、posterior或失败行设例外，不调整阈值。这是typed graph fork与first-layer copy的参数投影，超出旧B49/Q147掩码。

同CB若x_B相同，固定参数的理想h_B/logit_B/p_B相同。跨CB非恒定仍可能存在，但未执行不能声称实际父本输出必非恒定、有用或风险安全。原rank48证书不适用于改变后的H_B。

直接把原共享W1的20列清零会改Q，不能自动声称保Q。若存在Q读出全零的独占hidden单元，可能有隔离编辑；此处未扫描其是否存在。一般共享W1编辑另需证明W2_Q*delta_h=0或真实Q全词验收，不能借旧B49的rank证明所有W1编辑不可能。

## 最少新工作与原件缺口

当前BANK7 CAPTURE保存bank9/scores/p/logit/actions和mass→bank合并SHA，没有逐行mass33或x85。旧H49不能无损反演原preactivation/mass/x85。因此不能伪称可由旧H零成本重建新分支。

未来可截获一次原ActualPolicy.predict内部现有represent返回，记录mass/bank/pub。完整通过原A的六分数、动作、p、logit和合并摘要后，才评价新分支。每状态仅一次原predict/represent，不双算represent；保存全x85，后续同类分支可复用。

最多15066次原A predict、15066次新增B分支前向、一个T6候选；所有新增调用单列。T6保留prefix/actions，原占用可复用；根stored reward可用terminal substitution，posterior Bernoulli风险可用terminal occupancy mixture，0新图或逆序价值DP。仍需核fee_eta和reward-roundoff关系。

本helper仅局部计算接口，尚无未来执行GO、完整dataset admission runner、数值资格或结果。任何未来执行须固定父字节、profile、输入/输出、资源及唯一请求。建议沿BANK7原严格门作一次独立发展实验；其他global NDU合同须另行预注册。全部旧cohort已经曝光。

## 当前优先级

新的实际三bias编辑在其事前root合同下已取得正结果。优先冻结该候选、匹配3-bias梯度训练基线、真正未生成的留出评价。本结构分支仍是未运行机制设计，不与该正结果混成一个已成功模型。
