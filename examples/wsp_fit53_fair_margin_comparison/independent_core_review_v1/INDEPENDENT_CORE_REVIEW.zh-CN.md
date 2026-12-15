# Fair margin harness 核心：独立静态审查

**结论：同目标、同支持的核心实现未见新增阻断缺陷；有一项条件收敛界输出的域标注建议。** 审阅者没有参与该 harness 编写。本次只读取源文本并核对长度/SHA，0 source import、0 资格、0 NPZ、0 模型/solver/native/DP/host/Git API。

审阅对象为 `/workspace/scratch/51771058d29e/fair_margin_harness_5177_v1/source_v1`；SOURCE_SEAL 为 2,712 B，SHA `12a722ac77984f3546639704b33d23b91a686e9194a83c2edcc3a3bf0cdf2914`。18 个列入 seal 的文件全部重新核对长度和 SHA 一致。原 supervisor 85/90 秒时间分类项已由作者/root 修订，本审查不重复该项，也不将旧调度条款写成通过。

## 共同目标与支持

`worker.py::direct` 使用 `[A,1]`、目标 `-t`、相同的 147 维盒和 `t<=1`，`t` 没有下界。`projected` 对同一包计算 `b64-A@delta`，选择首个最小行，以 `-A[row]` 做上升步，再逐坐标 clip；当 cap 严格获胜时梯度为零。因此两臂数值优化的是同一 signed concave objective，而非给梯度臂另加 CE、ridge、softmin 或不同标签。

精确证书用原 Fraction RHS，不把 b64 的舍入值当作真实 RHS。signed 最优值若负，只能说明原非负 t 问题不可行；代码没有把负值改成零或标为原 primal 成功。旧 Q26 解、dual、GD 系数没有传入 common packet。

`candidate.py::create` 对两臂实行同一最终盒投影；只替换 3×49 个 Q 存储词。它重读唯一候选 gzip，检查 canonical、196 个 head 词及 Belief/非 Q 内容，随后用 `Fraction(new_word)-Fraction(parent_word)` 求实际增量。工作盒推荐与实际存储盒分别求证书，越盒不产生合法 primal 下界。

## 精确均值与各自对偶

`DyadicSum` 将每个有限 binary64 写成整数乘 2^-1074；完整迭代输入 delta_0 到 delta_(K-1) 的整数和除以 K，构成真正的精确均值。逐步不运行浮点平均，也不在末态、均值、最好点之间事后选择。父进程从 sum/count 回执重建均值并核推荐词。

令 cap 行为 a_cap=0、b_cap=1。对任意含 cap 的非负 simplex p，

f(delta) <= sum_i p_i*(b_i-a_i·delta) + p_cap

故盒半径 R 上的合法上界为

U = min(1, p_cap + sum_i p_i*b_i + R*||sum_i p_i*a_i||_1)。

`exact.py::upper` 正是该式，未丢掉驻点残差。LP 只使用本次负 marginals 的非负化、精确归一；PG 只使用本次 active counts/K，含 cap。它们不需要满足精确 stationarity 才能构成这个弱对偶上界。两臂自己的 U 先保留；双方输出封存后才取共同最小 U，并标为共享参考，没有回灌优化器。

合法候选的 L=min(1,min(b-A delta)) 用 Fraction 直接算；代码检查 L<=U。只有 U<required 才能排除要求，等号不能排除。负 L 仍保留 exact signed gap，但不生成原 nonnegative-t 的 primal gap。

## 真实输入与 toy 的隔离

`input_snapshot.py` 先核原 WSP30 整 ZIP、19 成员集合、公开/私有 manifest 和完成链；再绑定原母本 gzip/canonical、两份当前 H、状态/动作顺序、target、mask 和四份固定 graph 身份。`packet.py` 限定六个成员，A、精确 RHS、row metadata 都必须匹配已冻结的 current-snapshot 摘要。

1500 editable rows 的符号是 competitor +h / target -h；其 RHS 为原存储 H 与父 Q 词的精确实数点积差。1284 个不可编辑 terminal 比较在 optimizer 前按原 first-index 规则检查：目标编号较大要求严格正差，否则允许零差。没有将旧平台 H 偷换到当前问题。

16 个 pure toy 只覆盖 Fraction/control helper 的声明范围，没有声称验证 NPZ loader、HiGHS、GEMV 或完整模型。原始 cohort 本身固定为已暴露集合，未被写成新的泛化 holdout。只要维持固定哈希输入门，toy 数据不能被误当成真实 packet；本次也没有运行任何 toy。

## 一项非阻断的域标注建议

`run_pair.py::certify_arm` 的 `conditional_final_bound` 是工作盒收敛界加均值舍入误差、存储增量误差，界定的是 **F_Rwork* − f(delta_stored)**。它不能直接替代 `actual_certificate` 对较大 R0 盒的最优间隙。

当前主优化问题本来就是工作盒，`actual_certificate` 又独立重新计算 R0 上界，因此没有证据显示核心已声称错误的 R0 gap。建议仍在结构化输出中显式加入 `reference_optimum: work_box`；若需要 R0 条件界，再单列加上协议已有的 `98*(R0-Rwork)`，并继续保持 CONDITIONAL_ONLY。

纯符号反例说明该限定不可省：取 0<R<R0<1、f(x)=min(1,x)、候选 x=R，则工作盒 gap=0，而较大盒 gap=R0−R>0。本次没有构造或执行该数值案例。

## 结论范围

源码始终将 full forward、独立 H audit、NDU 记为 NOT_RUN，local acceptance 和 production adoption 为 false。此静审支持受限同目标 optimizer 对照，不代表完整训练对照、模型质量、额外泛化或真实部署已通过。条件机器收敛假设仍未认证；exact endpoint 证明并不依赖把该条件误写成已实证。
