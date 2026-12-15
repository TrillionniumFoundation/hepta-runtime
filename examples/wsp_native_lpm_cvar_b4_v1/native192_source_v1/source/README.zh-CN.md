# 候选4：原生主目标、LPM 与 ES0 的固定192次验证

本目录是**未执行的源码合同**。它把已经完成 Stage B 的 fit53 实际候选4接到既有 HIA Q32 DAG evaluator：32个旧日程 × 两条固定 law × 三个目标，共192次。所有候选动作、图、基线值、风险原子与原模型结果来自已封存旧原件；本目录不会调用模型、创建日程、训练、优化、重建环境图、重做旧资格或再次编辑权重。Pocket4 ModernBERT ACT 不在本次科学对象内。

## 所证明的对象

primary 使用原始图的 stored terminal reward，以及按**原始精确归一化 P**折叠的负费用；不把模型 Q 预测当奖励。LPM 使用终端绝对收益：STOP 为 −charge，SUBMIT 为带原 posterior 概率的 ±1−charge。LPM 必须逐原子取正部，不能对条件期望取正部。所有继续动作的 LPM 即时奖励严格为0，避免重复扣费。

旧 primary 和绝对风险期望并非同一数字。源码逐状态代入已保留的恒等式：
risk_mean = V_primary + expected_fee_roundoff_eta + expected_terminal_reward_roundoff_correction − current_charge。
它还核 stored_fee = terminal_charge − current_charge + eta。这里是对旧值的逐行代入，不递推产生新 Python value 或 distribution。

每组先等权混合16个 A 根分布，再确定唯一5%分位 tau_A。使用 tau_A−U_candidate_LPM/alpha 作为候选下尾 CVaR 下界，并与 A 的精确 CVaR 比较。ES0 是 LPM(0)，用候选上界与 A 的精确 ES0 比较。tau_A 是基线决定的充分证书；它不必等于候选分位，未获证可返回 UNRESOLVED，不改候选、尺度或阈值。

## 固定数值与精确零

S=16，K=2^32。所有 selected terminal LPM 必须在[0,4]，所有原合法 primary 折叠奖励绝对值不超过4；失败直接停止，不扩大尺度。原始所有合法行都先校验，且原全部边数精确为32486。每条边独立 floor(Kp)，保留重复 child 的顺序与乘法次数；缺失质量进入零价值 cemetery。

误差以原物理单位计：primary 最坏8420/K，LPM/ES0最坏4592/K；后者已包含每项 native RNE，不再额外加旧通用核界。状态局部 h=6−tick。原生 packet 只编码固定已存动作：终止为 terminal state；继续状态仅一条合法行。因此没有新的 argmax 选策略，也不存在新的动作 tie 搜索；此前实际 binary64 score 的 first-legal/first-index 选择在缓存中逐行核对。

在任何 native 调用之前，两个 LPM 目标各做64次**布尔结构归纳**，共60264状态访问。终止 g 精确为0则为真；继续节点要求原所有正 P 子节点为真。继续 reward=0，因此此规则同时证明原始精确 LPM 和 floor/RNE native 整数严格为0。只有该事前证明可令误差为0；native 输出0不能反推无误差。这个规则不看风险改善 margin。其他情况仍使用固定包络，允许未判定。

## 原件和信任边界

复用原66输入读取器的166个角色：38公开文件与128私有 ZIP成员，41,092,689逻辑字节；整原ZIP26,181,794字节做SHA绑定，192成员目录精确校验，未选64个旧RISK成员不解压。读取 B 的103个原角色，合计9,768,666存储字节，逐文件SHA绑定，包含实际forward、值/风险、根分布、原manifest/COMPLETE/result。B的未选候选1内容仅随原JSON载体出现，不用于验证、选择或新的参数计算。

common.py、inputs.py、world.py、view.py、api.py、contract.py、authority.py及原manifest/selection逐字复制旧已审源；保留原来源与原注释，未补造旧资格。现成3ABI和78call结果只读复用；3ABI只证明对应解释器和镜像的调用接口，不是新适配器逻辑已执行的证据。cloud120_owner.py也逐字复用旧owner；它保留历史fixed66措辞，调用配置现在明确绑定唯一native192负载。

本次真正的 native 算术是旧48544字节 ELF / SHA318e4f…的 Q32 DAG 求值。奖励定义、Fraction编码、输入验证、误差证书与文件生命周期仍由 Python 主机编排；不冒称全部已成为 HeptaRuntime MCP 或纯HIA程序。

## 预算、顺序和结果

全192 packet以及原件、幅度、拓扑和零支持证书先准备完，才加载调用 native。固定顺序为世界、learned/independent、primary/LPM_tau_A/ES0。所有192输入 packet、原始返回字节、完整uint64状态、调用意图、计数及逐图证书保留。原生全状态输出90,396个；核对30,132个旧 primary精确值、30,132个旧ES0指标，以及64个根 LPM 原子和。没有新的主机 value/risk DP。全局目标是同样64根等权平均及原四组保护条件；没有逐状态不降或实盘收益承诺。

实现冻结预算是在早期数学草案的资源提案之后、实际执行之前确定：科学1CPU/512MiB/60CPU秒、60秒科学验收；100秒child alarm；逐字复用owner的112/114/120秒终止/kill/reap边界；外层150秒。输出总16MiB、单文件16MiB，公开1.5MiB；启动时观测至少32MiB可用。资源界是拒绝门，不保证任何外部存储或调度延迟都能完成。COMPLETE写入属收尾，不能假称在科学60秒内持久化。原有30秒/256MiB草案未曾执行；这里未观察新科学性能后调预算。

COMPLETE_FIXED_192_NATIVE_MEASUREMENT只表示调用与证据链完整。CERTIFIED_FIXED_LAW_B4要求严格正J下界、四组primary均值不降、四组CVaR下界不降、四组ES0上界不增均被证明；否则为UNRESOLVED_NATIVE_CERTIFICATE。原B实验结论保持不变，不自动adopt，失败与未知状态不重投。

## 启动边界

源码与协议先由root审阅发布，再机械填外部ACTUAL_BINDING的source/protocol hashes。唯一owner key固定为 wsp-b4-native192-lpm-20261215-5177-v1，目录create-only。源/原件恢复只能复制已有固定字节，不重建native、重训模型或重算旧数据。当前未执行AST、资格、native、DP、solver或任何H请求；实际启动仍需root绑定最终请求。
