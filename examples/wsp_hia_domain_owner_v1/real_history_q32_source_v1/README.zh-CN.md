# 真实历史 Q32 / HIA 域验收 — 可执行冻结源 v1

本包由作者仅完成源码与 immutable Git blob 发布；作者执行次数仍为 H=0、测试=0、native=0、Git ref move=0。原始研究数据未被用于选择新参数、阈值、种子或科学判据。

## 已有真实输入

原 accepted-local → inverse 交易：runtime source commit 795c5a3430e936260d82dc0a0d6f7ab73353c5e8，actual commit 03d0263c567cb11129563ad022bce519a0c16187；H 1a27b467c82-10ced-1e667。ROG 根为 /home/qian-qi/wsp_axis1_accepted_native_transaction_20261215_5177_v1。逐字读取原67个 evidence 成员，总12,409,035 B；复用原纯 host audit，独立重建11个完整800 B控制器输出、2个完整1568 B patch输出和26条ledger，补验最终持久化state与全部17身份的真实来源。读取完整原父/候选/恢复容器仅用于历史字节证明，绝不实例化 Actor 或执行一次权重编辑。

原 native192：source commit 99f842a8c8c1985e5a3ac5b4cca14af4f9fd1eef，private metadata commit 4782fd6c81d5e3a0e0d3e21b4d6c5abddd43094f；H 1a27b35b79b-10ced-1e5e3。ROG 根为 /home/qian-qi/wsp_axis1_native_lpm_20261215_5177_v1。读取全部1155个 evidence 成员，共7,693,384 B；重新解码192个原 packet、90,396个原输出state和每一个完整u64状态码，验证逐次INTENT/RETURN/CERTIFIED、原动作与全部累计计数。原始private manifest只在原ROG位置读取并按完整bytes/SHA验证，不复制其payload到此源码包。

新 gate：runtime qualification commit 4e31b784156edc4a3e15c99bcf6f820a27566ea8；新image 167,232 B，SHA b51ae0709c8cc7b1d132ae41e15f20cee119d0a74e78be1667aa740119f9b428，entry wspdomv1_f9。完整52资格实测、17成功/35拒绝、两次17179869184完整u64拒绝及root独立审读原文均受绑定。原image会被逐字复制到新私有attempt目录，再只加载这份相同的合格image；不重新编译或重跑52资格。

所有已存在来源、路径、计数、bytes与SHA均已冻结在 FROZEN_INPUTS.json、原源码和 metadata 中。未来48资格的 H job/owner/COMPLETE 在该阶段真正完成后，由 root 构造实际 GO 字节；源码中不存在用于过去证据的占位值。

## 数学与真实身份

exact_q32.py 保持第一阶段组件逐字不变，精确 Fraction floor/ceil、先验顺序与signed range检查，随后pack('<q')；没有float、中途十进制近似、模2^64、截断或clamp。四个primary下界之和严格正，四个primary/CVaR下界非负，四个ES0上界非正才可PASS。无法证明者保留UNRESOLVED；原交易曾通过不会强迫新gate接受。

CVaR输入为真正包围实际值的区间：[原native LPM推导下界，原完整16-root mixture重新精确聚合后的实际CVaR差]。不会将单侧下界变成伪造的零宽真值区间。使用原始五门和原alpha=1/20；没有平均每root CVaR或换风险指标。

首17个绑定全部从原计划、source、owner、artifact/canonical/payload与patch真实字节重新导出，逐字与原11 controller比对。后7个绑定使用完整实际feature源、原数值profile、固定law/actual action、NDU目标与证明源、真实192证书、H/owner/completion来源和资格kernel bundle的有类型对象。没有sha(label)充当authority。Hash不能自行认证来源；root固定的Git/H/owner来源始终是明确前提。

## 执行顺序与资源边界

root 审核并冻结后才执行：

1. stage_source.py：唯一create-only namespace /home/qian-qi/wsp_hia_real_history_20261215_5177_v1。纯字节部署，0 child、0测试、0native。CPU10 s、AS256 MiB、外层H30 s。
2. 独立 qualify owner：仅编译源码语法并调用固定48个精确算术/类型/边界例；不读任何实际研究数组，不加载任何native image。直接child上限1，CPU软10/硬12 s、AS256 MiB、child wall10 s、owner wait15 s、外层H35 s。结果和owner必须完整成功、reaped、H succeeded0 durable。
3. root 以真实48资格的owner/COMPLETE/H终态构造唯一 ROOT_GO，并执行独立 consume owner。直接child上限1，CPU软60/硬65 s、AS768 MiB、child wall80 s、owner wait85 s、TERM等待2 s、KILL/reap等待3 s、外层H110 s。H内存上限1 GiB、CPU0、所有source与原始输入固定。

任一步出现残缺、错误、超时或未回收child，只保留现场并失败；不换key重试、不掩盖未知native return、不追加候选。owner只证明自己直接child已回收，不冒称全主机或所有后代安静。写入全部为新attempt内create-only文件，original evidence只读。

consume 只发6次新gate调用：INSPECT/PLAN/EDIT/VERIFY/ACCEPT/ROLLBACK，分别消费原controller序号1/2/4/8/9/11。若精确Q32为FAIL或UNRESOLVED，第5次必须拒绝且输出不变，随后第6次依据已认证的原inverse证据进入历史RESTORED状态。不会重新运行原controller、patch、NDU、模型、value/risk DP、训练或solver。

## 结论边界

新namespace初值(1,1,0,0)是本次有限历史审计计数，不是原生产generation。第6次只验收原inverse历史，不重新物理恢复任何模型。结果不证明新的生产写入、durable crash恢复、未知真实law收益、fresh holdout收益或GPT自主理解已完成。

本次重新解码所有原native输出并重建所有root区间。原all-state residual和原law-to-packet科学证明仍由原source/owner完整证据承担；不会把这次纯历史消费冒称重跑或重新证明所有state的科学DP。原三项error/classify/aggregate函数及四个原纯host源按 REUSE_AUDIT.json 保持逐字复用。

完整每次原state、event、receipt及新gate return保存在private转录；stdout只输出状态与计数。严禁以source-only包本身宣称任何实际资格或实际消费已经成功。
