# WeightCode 原程序到 Hepta 三偏置／Belief 的严格迁移条件

状态：静态源码审查与纯数学推导；不是新复现、不是新候选或生产采用授权。

## 1. 来源与本轮范围

固定审阅 [WeightCode 论文 v2](https://arxiv.org/abs/2611.25476v2)、作者仓库提交 [297c24db4b63c09a78d3552ac5f90865eaf95c9a](https://github.com/Gen-Verse/WeightCode/tree/297c24db4b63c09a78d3552ac5f90865eaf95c9a)、HF 数据修订4c27541829737b8a4c438634d12792043409706d的原SCAN程序及调用链；另审 [REA官方仓库](https://github.com/morluto/rea/tree/32e1378f00d0f89f5ae3d25d17040cca64bd8fbe) 的README和证据契约相关段落。固定读取身份不代表根据提交时间推断本地实际时间。

本轮没有导入数值模块、解码checkpoint/NPZ、运行forward/优化器/native/H/provider、安装或更新ref。根代理报告既有AI395 SCAN尝试被systemd-oomd约63.6秒终止、涉及四个进程，无owner receipt/最终结果；仍为失败／未完成。本报告未重新读取主机内存日志，不给出OOM前完成量或重现成功结论。

论文主协议排除标签目标驱动的优化与迭代更新。因此以后若实施下述Hepta LP、有限策略域搜索或NDU优化，须称为我们自己的扩展，不能列为WeightCode主协议的原样复现。全部源身份在SOURCE_INDEX.json。

## 2. 原SCAN程序确切做了什么

[centroid_meanrow_floor.py](https://huggingface.co/datasets/Boom5426/WeightCode/blob/4c27541829737b8a4c438634d12792043409706d/records/sessions/s9be29c2c302e4daa/final/centroid_meanrow_floor.py)：6851字节，SHA256 b003c6b9e7a03a3d367633b600cb2ca8cac11cde428ea12b55bdc60362fc5320。

三处支持：jump的128维embedding改为walk/look/run三行均值；I_JUMP的128维输出行改为三原语输出行均值；其bias改为三原语bias均值加b。最终b=0.9×m_floor，m_floor只来自无jump语法命令中**原模型胜者属于WALK/LOOK/RUN的OUT位置**；第126–127行排除了TURN_LEFT、TURN_RIGHT、END胜出位置。

程序另算新jump位置不对称统计与64旧经验行的标签条件间隔，但a_hi、m_lo仅打印，不进入最终b。新位置由原模型对“用缺席原语替换jump”的命令预测来定位，不等于真标签定位。

该程序无ridge、最小二乘、反向传播、迭代优化调用；有完整前向和有限语法遍历成本。公开仓库另有ridge-head示例，README明确它不是论文程序。不能用该示例给SCAN错误归类。

模型803975参数；作者记录最终变化257词。run.json的2567修复计数属于dev选择记录，不能混为test结果，更不是本次OOM实测。原记录编辑器为Claude；本次没有重新调用GPT／其他LLM搜索程序。

### 完整静态成本闭包

| 阶段 | 顶层forward | 输入行 | ≤512行内部批次 |
|---|---:|---:|---:|
| scan_experience校验primitive1+old64 | 2 | 65 | 2 |
| update旧经验64行 | 1 | 64 | 1 |
| update参考与centroid-jump各964行 | 2 | 1928 | 4 |
| update无jump命令13203条，外层2048分批 | 7 | 13203 | 26 |
| test的base/child各2568new+1000old，外层1024分批 | 8 | 7136 | 16 |
| **完整成功路径** | **20** | **22396** | **49** |

静态语法计数：34个V、102个S、20910个C；无jump分别27、81、13203。含jump且非裸jump的7706条取步长8得964。driver仅一次update，其内部为10次forward，**不能把这10次当整次reproduce**。精确调用位置见STATIC_CALL_GRAPH.json。没有推断OOM前这些调用已完成。

程序可生成整个语法的命令字符串，且无jump全量前向包含测试域可能出现的输入。这与提供test标签不同，也不满足“程序完全未接触测试输入”的更强假设。

## 3. 完整竞争者阈值定理

理想实数算术下固定一个输入的hidden。原类分数l_k，原语集合P均值为m=|P|⁻¹Σₚlₚ。新类j改为均值行加b，故l′_j=m+b，其他类分数不变；合法动作按first-index argmax选择。

**安装j的充要条件**，对全部合法k≠j：

\[
b>l_k-m\ (k<j),\qquad b\ge l_k-m\ (k>j).
\]

**保持旧胜者k≠j的充要条件**：

\[
b<l_k-m\ (j<k),\qquad b\le l_k-m\ (j>k).
\]

证明：逐个比较j和竞争者，等分时较小索引胜出。多个新目标取全部安装下界，受保护旧位置取全部保持上界，得到带显式开闭端点的b交集。交集为空就不能由该单行偏置同时实现；百分位数不能替代交集证书。

### 原程序覆盖部分的正确结论

SCAN原语索引0、1、2，JUMP索引3。对程序纳入的旧原语胜出位置，D=l_k−m，g=minD，理想算术g≥0：

- g>0时，D−0.9g≥0.1g>0；
- g=0时，D≥0，且旧原语索引较小，平局仍保留旧胜者。

所以该构造对这个子集有保留解释；并未自动证明所有旧输出位置或新jump安装。

### 手算反例：被排除的TURN位置

其他未列分数足够低：

| 位置 | WALK/LOOK/RUN | 原JUMP | TURN_LEFT | 原胜者 |
|---|---|---:|---:|---|
| s₁ | (3,0,0) | −2 | −2 | WALK |
| s₂ | (0,0,0) | −2 | 1 | TURN_LEFT |

s₁给D=2，所以b=1.8。s₂被筛除，新JUMP=1.8却超过TURN=1。两个不同仿射hidden点可实现该分数表。反例否定的是“该floor规则普遍保护全部旧行为”，**不是声称未读取的实际作者checkpoint就有此失败**。同理，新位置三原语分数完全相等，仍可能被更高的TURN/END压过。

另两项必要边界：

- 均值embedding不一般性推出均值hidden：f(x)=x²在−1,+1上，f(mean x)=0≠mean f(x)=1。Transformer的非线性使“identity平面近线性”成为待检验假设。
- 原程序写回F32，forward大量用F64再转F32；存储均值不自动满足理想logit均值等式。若各类有统一误差界e_k，充分间隔须加入e_j+e_k；无全域算术界时只验证具体序列化候选的完整实际forward。

## 4. Hepta三偏置：联合策略域，而非逐词单独合法

本轮逐字读取冻结Actor、task和物理head adapter。实际q顺序为

\[
[0,q_{\rm WAIT},q_{\rm READ},q_{\rm REPAIR},1-2p,2p-1],\quad p=\operatorname{sigmoid}(z).
\]

adapter将network.w2每行48词与该行b2拼接，共4×49=196个binary64词；task动作顺序提供语义，不只是由49stride猜测：

| 物理head行 | 实际动作／用途 | bias词索引 |
|---|---|---:|
| 0 | action1 WAIT | 48 |
| 1 | action2 READ | 97 |
| 2 | action3 REPAIR | 146 |
| 3 | Belief logit，生成反对称终端分数 | 195 |

Actor blob2932f120…/SHA c91ef40c…、task blob0a9797e1…/SHA51139ba5…、adapter blob1b5f06ed…/SHAea5361dc…共同绑定映射。Belief的49词为147..195；两个SUBMIT不是可独立修改的两套affine rows。

固定H、Belief、mask、first-index规则，三个偏置改变量δ₁,δ₂,δ₃，其他动作δₐ=0。预定共同策略π可实现，当且仅当每个声明状态、每个合法a≠π满足

\[
q_\pi-q_a+\delta_\pi-\delta_a
\begin{cases}
>0,&a<\pi,\\
\ge0,&a>\pi.
\end{cases}
\]

这是三维带开面的有限线性可行域。把严格约束替成固定正间隔是保守内缩，会排除某些近边界可行解，须披露。

**独立word-box投影仅当整个box包含于联合策略域时有策略保证。** 若Lᵢ≤δᵢ≤Uᵢ，各比较最坏间隔为qπ−qa+Lπ−Ua，未编辑动作用L=U=0。每项满足对应开闭条件，再加实际算术向外余量，才覆盖盒内全部点。

反例：q₁=q₂，目标较小索引1要求δ₁≥δ₂；两个坐标投影都可为[0,1]，笛卡尔积却包含(0,1)而选择2。因此“每个word在合法区间”“nearest-parent距离最小”不推出联合动作正确。

HIA三偏置word-rank投影器可处理有限性、布局、old-word、排序、forward/inverse记录；它本身不证明box源于安全策略域、NDU最优或完整模型post-state承诺。Rust单层forward也不能替代完整Actor。

### 为什么margin进步可能没有端到端收益

有限图、固定law、确定性argmax下，若全部相关状态动作不变，轨迹分布、费用、根价值和风险都不变。因而开策略区域内硬NDU目标局部常数，理想参数梯度几乎处处为零；增大间隔可以完全不改变收益。

这不证明传统训练无用。梯度训练通常优化概率、soft policy、Bellman回归或margin surrogate；须明确与硬NDU目标的差异。三偏置编辑对比147词／全网络训练，也不是未经说明的同支持对照。

renewal Actor的predict/represent直接读取core.tables，raw/generator元数据不在每次forward中直接消费。仅改raw而未正确材料化并绑定tables，不能声称修复First-Passage/Reset行为。改变归一化gauge但保持全部表示不变，同样不应预期收益提升。

## 5. Belief必须和Continuation Q共同解释

理想且clip未激活时，t(z)=2σ(z)−1=tanh(z/2)。令C为合法非终端q最大值；STOP=0合法所以C≥0。终端索引4、5晚于非终端。若0≤C<1，定义

\[
a(C)=\log\frac{1+C}{1-C}.
\]

则−a(C)≤z≤a(C)时非终端获胜，端点平局也归非终端；z>a(C)选SUBMIT_1；z<−a(C)选SUBMIT_0。C≥1时理想有限sigmoid终端不能胜过非终端。实际clip范围外必须改为clip(z,−700,700)的条件；F64饱和与平局需实际算术门，不能照搬无截断式。

仅编辑Belief bias c时，这是z+c的区间／半线约束。49词编辑在固定H上仍affine，但阈值含log，需要向外区间证据。Q与Belief同时修改时C也变，不能复用Belief-only阈值；改表示或物理core时不能沿用旧H。

### 手算反例：Brier改善，真实价值下降

真实后验p*=0.9，立即正向提交真收益0.8。继续获得完美信息、支付0.15费用，真continuation value=0.85；读出却低估为q_continue=0.75，其他动作更低。

| | 原p=0.8 | 修正p=0.9 |
|---|---:|---:|
| 终端读出2p−1 | 0.6 | 0.8 |
| 实际动作 | continue | submit |
| 真期望价值 | 0.85 | 0.8 |
| expected Bernoulli Brier | 0.10 | 0.09 |

Brier=(p−p*)²+p*(1−p*)。完全正确的Belief改善Brier 0.01，却因低估的continuation读出提前停止，价值下降0.05。该构造没有把oracle law id送给策略。

所以Belief signed margin、校准、NDU收益是不同证据。应验证终端置信度跨越的阈值是否与真实继续价值相容，不能把置信度变大本身当能力提升。

## 6. 局部电路接回NDU的条件

固定有限DAG law、原策略真值V₀、候选共同策略π、即时净奖励r与后继矩阵P，有

\[
A_0^\pi=r_\pi+P_\pi V_0-V_0,\qquad
V_\pi-V_0=(I-P_\pi)^{-1}A_0^\pi.
\]

DAG逆矩阵是有限非负级数。因此对全部声明保护状态的一阶优势非负，足以保护各状态值；这是充分条件，其可行域为空不排除其他非降策略。这里用原reward/费用，不能把网络预测Q作reward。概率解释另需原law归一化；raw stored系数对象须分开声明。

多law必须由同一可观察输入策略、同一组权重实现。分别求各law最佳动作再拼接不是共同权重证书；同一完整可观察输入若要求互斥动作，权重搜索不能创造缺失信息。固定law也不自动证明未知真实市场law，后者需要独立误差假设。

平均价值不蕴含风险改善：baseline恒0；候选以0.51概率得+1、0.49概率得−1，均值改善0.02，但lower-CVaR₀.₀₅=−1、ES0=0.49，均更差。因此应保持已冻结的全轨迹收费、组混合顺序、四组价值/CVaR/ES门。

WeightCode程序可以提出局部机制；接受仍须完整模型、实际动作、固定law值及风险证据。论文准确率、signed margin、LLM解释或native返回0均不能替代这些门。

## 7. 后续可证伪设计：仅提案，不改已冻结实验

不修改现有fresh32的31科学源、12标签、种子或选择协议；本报告不授权新seed或重试OOM。下列只能进入另行冻结的研究。

| 问题 | 最小对照 | 判据 |
|---|---|---|
| 是否覆盖全部竞争者 | floor-only与all-competitor/tie规则，含TURN/END反例 | 全合法竞争者间隔；空交集原样保留 |
| 三偏置能否实现策略 | 已冻结策略的联合可行域／box内含证书，对比逐维投影 | 3个真实bias支持、193保护词、原mask/tie |
| Belief是否因Q失配害值 | no-op、Belief-only、Q-only、joint | 完整价值、四组风险、校准分别报告 |
| 是否误把输入退化当权重缺陷 | 正常checkpoint+正常输入；同checkpoint+预定输入退化，均保留no-edit | 提案率、拒绝率与最终行为变化分开 |
| 阴性对照是否触及构造信息 | 打乱真正参与状态→目标动作／奖励的语义绑定，禁止oracle law id | 不仅打乱只进日志的标签 |
| 传统训练比较是否公平 | 相同3词或49词支持、数据暴露、选择预算；明确hard NDU或surrogate | 前向、solver、gradient和选择成本全计，不只比写权重耗时 |

一个容易误用的对照：原SCAN程序返回的deltas对y_old数值没有数据流依赖，y_old只用于诊断。其余输入固定且重排不触发空集/格式异常时，重排y_old改变打印而不改变构造。这是源码可预见性质，不能证明程序有效，也不能因此宣称程序有bug。有效机制反例应破坏实际依赖的语义，或制造阈值竞争冲突。

迁移应重读结构、重算阈值，而非复制另一checkpoint的delta。既有公开SCAN test、旧fit53状态或已经曝光的风险结果都不能作为新的未知留出。建议先对既有已选策略补最小联合域／算术证书；不能为了得到正结果不断改scale、目标或状态集合。

## 8. REA可借鉴的架构与严格边界

官方REA是 [morluto/rea](https://github.com/morluto/rea/tree/32e1378f00d0f89f5ae3d25d17040cca64bd8fbe)。其 [MCP contracts](https://github.com/morluto/rea/blob/32e1378f00d0f89f5ae3d25d17040cca64bd8fbe/docs/reference/mcp-contracts.md) 规定Evidence的normalized_result、raw_result、analysis_profile、身份、coverage和未知状态，并区分provider失败与宿主超时。在本轮已审官方README/契约中，没有神经权重全局最优或NDU最优的证明／基准。本报告没有安装、激活或运行REA。

可借鉴的是“问题—可定位证据—可复核比较—保留未知”。Hepta应落实模型/pipeline/generation、算术profile、编辑计划、完整forward、固定NDU多风险目标和回滚证据；证据摘要不能替代原件闭包，缺失/未知不能提升成PASS。

权重计划器、HIA domain gate、原生patch、Rust MCP/存储适配层、完整Actor是不同组件。三偏置投影给机械编辑计划；控制器执行既定状态转移；整数核只认证绑定图/目标；这些不自动闭合生产模型质量或任意崩溃恢复。inverse还原参数视图，也不证明任意异常都能恢复整个gzip/canonical和持久化状态。

## 9. 本报告可以支持的结论

可移植的是结构明确、可重执行的权重构造及其反例检查；对Hepta还可把联合三偏置动作条件、Belief/continuation阈值、值与风险分开做证书，由HIA消费精确word计划与证据身份。

已给出：局部安装充要条件；SCAN floor规则的真实覆盖范围与一般化反例；联合bias-box充分条件；校准改善而价值下降的反例；固定law价值桥及风险反例。没有声称新候选改善、GPT理解全部电路、三词编辑全局最优，或fit53修复了pocket4 ModernBERT实盘模型。

原OOM和既有失败/未知保留。本轮新增科学调用为0。静态来源索引、完整成功路径调用预算随附；原始源码字节不改写，尤其不经JavaScript Number重序列化原metadata大整数。
