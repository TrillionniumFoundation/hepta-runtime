# Belief 信息不变性与 B49 可修复性

状态：源级推导与有限诊断合同；本项尚未扫描原数组、求秩、生成候选或评价新模型。

## 原源提供的两条路径

fit53 non-GRU 的 joint_deploy.py（4445 B，SHA256 c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26）先以物理表、先验和完成观测生成 mass33、bank9，再将它们与 public43 输入85→48→4网络。bank[7]对应第三个horizon=6、第二个threshold=0；最终Belief另由第四个神经输出的sigmoid产生，Call/Put取其相反仿射变换。

bank只是导出模型自身的预测统计量，不是外部真实law的posterior；存储表行和及浮点漂移也不保证它严格在[0,1]。这项诊断不改原先验索引、物理表或模型语义。GRU分支的bank本身是神经输出，不适用以下表递推结论。

## 信息不变性

固定joint_task的deadline6、原物理参数与公开duration/drive/prior。完成观测的likelihood由observation_tick、observation、reliability与固定confusion决定。原failure概率外生；REPAIR只改sensor的broken与charges，不重置物理隐藏过程。

给定成功观测历史，精确原表递推为：

    v_(i+1) = m_i K_i
    m_(i+1) = v_(i+1)                       若无完成观测
    m_(i+1) = v_(i+1)*e_(i+1) / sum(...)     若有完成观测
    b_6 = m_6 · 1_(u>0)

因此同一信息下，budget、charges、broken、pending及费用参数本身不进入b_6。它们仍影响Q的合法行动和成本，不能从整个策略表示中删除；pending未返回的观测不能被填入输入。该独立性只覆盖原外生failure和sensor-repair语义。

首轮B专用信息类C_B保留tick、全部物理公开序列、固定模型身份与成功观测历史，比较其余字段的变化。它不同于完整策略C，不能用来放宽Q的可观察合同。实际bank逐词一致或误差多大仍需原FORWARD验证；源码依赖等价不自动证明任意硬件上下文的逐词相等。

## 最后一步 REPAIR 的机制分解

tick5下WAIT和REPAIR若均合法，使用相同到期请求与completion law；对应child都在tick6，观测信息相同，费用及broken可不同。实际边的配对、概率及原A child动作都必须检查。由于child只能终止：

    Q_A(REPAIR)-Q_A(WAIT)
      = sum_y p_y * [reward(child_R,A(child_R))
                   -reward(child_W,A(child_W))
                   -(stored_fee_R-stored_fee_W)]

不能提前删掉reward项：共享Belief可能对费用/broken响应，使两个child的原A终端动作不同。只有配对reward相同且费用差非负等原件门通过，才得到WAIT的primary非劣结论。secondary风险须按posterior-Bernoulli减最终charges构造，不能再减stored_fee；终端动作不同须另验全部LPM。该分解是固定有限图机制分析，不等于某神经元导致真实市场损失。

## 精确 B49 合同及秩证书

冻结h=[H48,1]，参考logit z=h·b。对已确认信息等价状态对，取D的行=h_i-h_j。要求参考logit完全不变等价于Db=0。最小二范数投影形式为：

    b_new = b_old - D^T (D D^T)^† D b_old

此式不代表数值投影已稳定实现或模型价值改善。截断SVD的数值秩也不是精确不可行证书。

D的bias列为0。若hidden48列存在非零48阶minor，则精确rank=48，Db=0强制hidden系数全0，只剩常数bias。它定位了冻结表示与“完全logit不变性”合同的冲突；此时B-only无法同时保留非平凡logit辨别力。

有限binary64 H词是二进有理数。可把选中minor映射到奇素数域：分母2幂可逆，模p行列式非零推出原有理数minor非零。证书须绑定原H词、48对状态、素数和消元证据。模p为零不能反推有理秩不足。当前没有求该秩，不能报告rank48已发生。

这只针对精确参考logit相等。sigmoid量化平台、clipping或允许误差形成更宽可行域，不能据满秩排除。若要求|Db|≤epsilon，还需可靠逆界、条件数或精确对偶。满秩本身也不是“权重损坏”证据。

## 质量与控制验收

在某信息类内条件posterior恒定、使用预先固定共同非负权重时，平均预测概率的Brier/交叉熵不高于类平均原损失；Brier减少量是预测概率方差。这是凸性结论，不保证逐状态非降，也不保证使用不同占用权重的两law分别非降。logit投影并非概率平均。

proper-loss改善不能替代NDU：terminal score变化会改continuation竞争、路径和费用。直接接通bank[7]属于额外路由/结构编辑，不能计成旧B49/Q147参数支持内的成功。若继续该路线，需单列A、解析路由、Q编辑及组合，匹配支持的训练基线，以及原价值、风险、未修改部分和新的留出验收。

首轮诊断仅报告信息类覆盖、bank与teacher类内差、neural logit/probability类内差、成对WAIT/REPAIR的reward/fee分解。类别键不能使用teacher posterior、reward、advantage或world/law标识；这些只能用于事后评价。H49秩计算另封输入和预算，不与描述性诊断混算。本文件没有宣称新模型收益或生产修复。
