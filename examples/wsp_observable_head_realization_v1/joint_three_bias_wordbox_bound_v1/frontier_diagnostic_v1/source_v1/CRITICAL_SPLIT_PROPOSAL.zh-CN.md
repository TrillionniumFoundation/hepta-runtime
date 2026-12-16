# 下一31批的有根据分裂提案（未运行）

## 先让统计决定瓶颈

现U下降而L不变意味着只收紧了同有限模型的可证上界，没有新增模型收益。本轮只读统计给出真实重复mask、继承frontier来源、各轴已观察的子盒动作收缩和root贡献。下面只预先规定一个可否证的后续方法；没有在存量数组上尝试它，没有选新候选，更没有保证它优于midpoint。

若同world/mask在多个box反复出现，且原graph/target身份相同，其relaxed Bellman问题相同。已完整验证的向量证书可复用；这节约重复算术而不自行降低U。若high-U frontier仍保留许多动作，分裂应尽量穿过真实可能动作集合改变的位置，不能仅因为某条witness难以共同实现就删它。

## 确定性 critical-action split

沿现有frontier继续，lower、radius、32world/两law不变。每轮仍选最大U、再最小node ID，完成64图的原upper后才决定分裂。后续最多31个新64图batch，原63节点成为历史，最多125节点/63frontier；不假称仍只有63节点。

在同一已求box上，按有符号root excess的正部降序、world/law固定字典序选最多8个world-state观测；优先已保留两law witness分歧，其余按不确定action-pair和state index固定排序。这个顺序是启发式，state不一定root可达，witness不一定唯一最优，不能作为剪枝证据。必须另封精确挑选字段/重复world去重规则后才执行。

对每个挑选state，取一个固定排序的可能action pair(a,b)。若a或b属于可编辑continuation，则固定另一score在当前box对应的严格/弱端点，使用真实captured t与RNE(t+b)找有序word轴上第一次比较翻转。first-index要求：为了a胜b，b<a时严格大于；b>a时允许相等。二分最多64次；转折k只在lo<k<=hi时给cut=k-1。±0分别保留；若无内部转折不造cut。逐端点判断要使用原wordbox语义，绝不以q-b倒推t。

最多16个cut候选，每个只在预先选定最多8行的两个子盒上重算可能动作集合，选择最大“被排除可能动作总数”；平局按轴、cut整数升序。两个子盒分别非空且覆盖原box，每个字节word只属于一个子盒。局部筛选不算root收益也不新增DP；若所有cut评分为0或不存在，则回落已资格numeric midpoint。最终剪枝仍只允许完整原Bellman上界<=既有L。

该候选cut评分是数据驱动的分裂顺序，不是评价policy的新科学候选。最坏附加RNE可预封为每batch 16*64（二分）+16*8*12（两个盒3轴端点）=2560，加少量初始端点读取另定<=512，总<=95,232 RNE/31批；它必须在后续新protocol计数，不能宣称本次0RNE已经覆盖。原31批2,802,276个possible-action RNE不被免除，若复用证明可减少实际数，但不得提前记成0。

## 成功判据与比较限制

后续若获准，报告相同完整有限模型的U、gap、实际新增64图批数、唯一mask数、证书复用数、附加RNE/CPU。从当前frontier继续的31批，不能与旧从root开始的31批作无混杂效率对照。若要做严格midpoint对照，必须同一起始cover、相同DP/RNE/CPU预算及独立冻结两个分支；本提案不自动授权或执行双倍实验。

即使分裂顺序没有降低U也要保留真实结果；不能追加半径、候选或无限延长预算。如果高U完整box动作已全部唯一，分裂不再解决该box的primary上界；它对应captured模型的固定policy，但是否满足原Actor/风险仍需另外完整门，不能借本统计安装权重。

本提案不修改现已执行31批source，不动fresh12，不产生新候选或新holdout；只有根节点另审新的完整执行包后可运行。
