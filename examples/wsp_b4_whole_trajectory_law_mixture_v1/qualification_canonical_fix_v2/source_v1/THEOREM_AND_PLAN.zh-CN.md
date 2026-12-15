# 固定 A／B4 的整轨迹 latent-law mixture 证书

## 冻结对象与目标

本方案只使用已完成 Stage B 的原 A、固定 ordinal4（B4）、原32开发世界和两份固定 law 的根价值／根收益分布。候选、primary、alpha=1/20、世界权重和旧接受结果全部不变。它是原开发集上新的事后精确代数分析，不是 holdout，也不重跑 forward、状态 DP、风险分布 DP、native、训练或权重编辑。

对每个 split，先对16个原世界均匀混合。之后用同一 lambda∈[0,1] 在独立 law 与 learned law 间选择**整条轨迹的一个 latent law**：

P_lambda^pi=(1−lambda)P_independent^pi+lambda P_learned^pi。

pi 固定为 A 或 B4，不使用 lambda、law ID 或 teacher posterior 作为新的策略输入。选择 law 的随机变量在整条轨迹中保持不变，且此族中的 world 权重一直是1/16。原有记录中 teacher posterior 仅用于风险 evaluator。

这不等于每一步重新随机选择 law 或把两套转移概率逐边混合。后者会产生交叉项：例如一律产生00与一律产生11的两条轨迹律，其 whole-trajectory mixture 只含00/11；逐步混合还会产生01/10。本证书不覆盖这种 rectangular/history-adaptive 切换，也不证明任意未知真实市场律属于这里的凸包。

## 主目标与 ES0

原 primary root 取自 RESULTS 中的 stored terminal reward−逐边 stored fees 的归一化期望。没有把风险分布的均值冒充 primary。原 legacy risk 的 payoff 是 terminal Bernoulli±1−terminal累计charges，STOP 为−charges；两者还可能相差原 fee/charge eta 和 terminal reward 舍入修正。

令某 split 下两个 law 的 B4−A primary 差为 d0,d1，则

D_primary(lambda)=(1−lambda)d0+lambda d1。

其闭区间最小值为 min(d0,d1)。ES0 指 E[(-X)_+]，不是 lower-tail CVaR。作为固定 payoff 函数的期望，它同样在 lambda 上仿射。报告其改善量为 A_ES0−B4_ES0，正值表示风险减少。ES0 的最小改善也在0或1。

## lower5% CVaR 的全部有限断点

对一个固定 policy，把两个 law 的 payoff atom 支持取并集并升序列为 x1<…<xn。质量

m_i(lambda)=(1−lambda)m_i0+lambda m_i1

非负且总和1。CDF前缀 C_k(lambda)=Σ_{i≤k}m_i(lambda) 在 lambda 上仿射。列出每个 k 的方程 C_k(lambda)=alpha 的所有内部解：

lambda_k=(alpha−C_k(0))/(C_k(1)−C_k(0))。

只保留严格落在(0,1)的解。若分母为0而 C_k≠alpha，没有断点；若 C_k恒等于alpha，该行在整个区间相等，不制造无限多个断点。再加入0、1，并合并 A、B4 的全部断点。

两个连续断点之间，没有任何 CDF 前缀穿越 alpha，因此下分位 atom 的位置保持不变。若其索引为 k，则

CVaR_alpha(lambda) =
[Σ_{i<k} x_i m_i(lambda)+x_k(alpha−C_{k−1}(lambda))]/alpha，

在该开区间上仿射。全部 atom 的概率只在端点可能消失；内部联合支持各 atom 均为正。即使 CDF 恒等于alpha，采用第一个 CDF≥alpha 的定义，上式仍成立。

在断点处，取整颗边界 atom 或取下一 atom 的零部分给出同一值，故 CVaR 连续。**两 policy 的 CVaR差在公共断点间连续仿射，其整个闭区间最小值必在有限断点集合中。** 仅核 lambda=0和1不充分。这里由分位定义确定的 boundary atom 不是新选择 alpha 或新拟合风险阈值。

程序用累计质量与累计 payoff×质量的前缀，在每个断点用最多16次精确比较查找 first-CDF≥alpha。它不按每个 lambda 重扫全部 atom，不做模拟或近似。

## 一个固定 alpha=1/20 的必要反例

只用于新合成资格：A 的 independent law 为常数0，learned law 为常数2。B 的 independent law 为常数1；其 learned law 在−10处质量1/40、16处质量39/40。

两个端点的 B−A lower-CVaR 差都严格为+1。但公共内部断点是19/20与38/39；在 lambda=38/39，A 的 CVaR=38/39，B 的 CVaR=−170/39，差为−208/39。完整区间最小值为该负数。这个例子排除“两个 law 各自 CVaR 改善，所以任意 mixture 都改善”的错误推论；它不是对 B4 的实际结果预判。

## 可执行证书与工作上限

输入只读4角色，共142863 B：Stage B COMPLETE、MANIFEST、RESULTS，以及13584 B的原 ROOT_RISK_DISTRIBUTIONS.json.gz。后者原样包含A、ordinal1、B4三个旧臂；只给 A/B4 的128份根分布做 Fraction 数值分析，ordinal1只做容器尺寸核查。不得以新 axis 最优提案替换 B4。

每个根分布至多1458 atom，单law的16根 coalesce 前最多23328项。一个 policy/split 的两law支持并集最多46656 atom，四个前缀总计最多186624项。逐一检查全部根概率归一、原8组 pooled指标（含mean、variance、Pr<0、ES0和CVaR）相等，以绑定原atom／charge语义；这些 endpoint 指标代入不是新分布 DP。

每个 policy 的最后CDF恒为1且不产生内部断点，故每split公共断点总数至多93312；两个split合计至多186624。每断点查询两policy，最多373248次查询／5971968次二分CDF比较。另有186622个区间线性证书上界。只作精确 Fraction 运算，不把lambda/rank转为binary64。实际复杂度还依赖有理数位长，计数上界不是walltime保证；预算不足则保留失败，不能采样或静默截断。

private输出保留四条完整CDF与加权前缀、所有lambda断点及其来源、所有区间CVaR差的系数。公开输出报告每split三指标全lambda最小改善值、确定性首最小点及负witness（若存在），并区分严格改善 min>0 与非恶化 min≥0。primary和ES0的端点最小值会与全断点计算交叉核对。原Stage B接受状态只作历史字段保留，新post-hoc结果不覆盖它。

本次为1CPU/512MiB，CPU60s、科学验收90s、alarm105s、owner115s等待+5s reap；外层建议125s。CREATE_ONLY／source seal／原件SHA／唯一owner沿既有框架。COMPLETE持久化在收尾窗口，不声称fsync硬限90s。失败、缺证或UNKNOWN没有全family结论，也不自动重试。

新资格仅8个小型有理fixture，覆盖16根先混合、坏质量/重复atom拒绝、partial boundary、恒等alpha前缀、endpoint零质量、上述端点阳性但内部阴性反例、完整断点／线性证书、常数payoff平移和同时断点。资格与真实分布分析均尚未执行；原资格不重跑。

## 可以和不能推出的结论

若全部有限断点给出非负差，则在这两个已冻结整轨迹law的凸混合族中，固定A/B4的对应split指标对每个lambda非恶化；严格正的最小值才是闭区间一致严格改善。若为负，保留确切lambda与两policy值。

这不是对未知真实law的无条件保证，不涵盖每步切law、任意世界重新加权、fresh holdout或部署授权。没有改变 PG3 对照的直接臂、候选、目标或alpha；也没有借此比较新的三轴提案。

## v2 资格比较修正

v1第6项资格把约分后的精确结果字符串与未约分的`-208/39`比较，导致失败；二者的有理值相同，`-208/39=-16/3`。v2改为Fraction数值等式，并在每项断言前持久化结果和toy计数。实际A/B4分布尚未分析，定理、候选、alpha和扫描算法均未改变；v1失败原件保留。
