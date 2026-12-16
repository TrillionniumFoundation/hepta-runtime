# 原31批 frontier 只读诊断 v1

这是对已完成 H 1a27cbc4bb3-10ced-1ef87 的存量输出做一次有界统计。它不读取原图/捕获t4，不调用旧producer，不产生DP、RNE score、候选、权重、模型、native或新世界。

## 精确读预算

原件2021件，全部一次whole-SHA读入：1984个case gzip 10,007,779 B；31个SUMMARY 357,318 B；最后cover 211,457 B；原MANIFEST 545,674 B、RESULTS 15,679 B、COMPLETE 1,553 B、原OWNER 555 B；原alignment point authority17,673 B。合计11,157,688 B，固定上限18,200,000 B。只解1984个既存gzip，不解任何checkpoint/INPUTS/POINTS/新数组。每个gzip逻辑上限40 MiB，总逻辑上限1 GiB，这是解压资源界，不冒称原磁盘读量。遇界失败保留，无自动重跑。

AI395 CPython3.14.4使用原执行路径。为使本次总科学原件读预算明确，解释器whole-SHA仅引用此前真实观测；本次只核路径、版本、文件大小。这个限定写入STARTED，不把历史ELF哈希冒称新的全字节核验。新source/request的SHA仍逐字核。所有数值统计为stdlib Fraction/整数。

资源：CPU0、512 MiB，CPU软29/硬30秒，analysis接受45秒、alarm50秒、owner wait55+reap5、owner终态60秒、H90秒。所有继承限额只能降低。文件16 MiB、输出总64 MiB/128件，预先要求128 MiB输出空间。

## 输出回答什么

1. 每批完整64个现有根值的精确平均、四组均值；对31个SUMMARY和原最终RESULT/cover再做标量交叉核。
2. 31个全局可能动作签名、992个world-context签名及跨批重复率。两law共享动作集合本身计992次，不能把这一必然重复误称额外浪费。真正重复world/law/mask还核原values向量与first-witness摘要相同。
3. 每world/每批不确定状态数量、各action及action-pair出现数、两law所选松弛witness的分歧及少量原state index。均是保留记录的统计。
4. 以final tree和31个保留根值重组标量frontier历史；不进行状态值递推。每个已求子盒与父盒做动作集合包含检查，记录由哪条单轴切分伴随了动作集合缩小及条件上界下降。
5. 当前32个frontier的继承来源、上界分布、实际数值区间宽度、相对固定AXIS1的64个有符号root贡献。子盒没有重新求值；父盒动作集合仅是它的superset。对最可能影响后续分支的world/action pair给可审元数据，不声称已经取得精确score阈值。

## 证据和限制

原case的Bellman不等式、原图归一化、全Actor实际历史沿已封存原件与已审source继承。本统计不重新证明这些不等式；只检查现有证书结构、whole SHA、动作mask、root和分区标量。相同mask重复的完整value摘要使用SHA身份而非新DP。

一个记录的relaxed witness不代表所有并列最优策略。发现其不能由共同bias实现，不能据此降低上界。重叠树边的bound drop不能相加为全局收益归因。一个world/root的负excess也不等于候选损失，因为这是不同参数子域的已保留upper与固定incumbent之间的比较。

最终仍为同32曝光world、两fixed-law、半径1/16、captured-prefix RNE模型；不是原NumPy Actor整个box，不是whole-network/global/general-NDU最优，也不是CVaR可行域的精确最优。

## 持久化

新目录独占mkdir；只读原件。每批先写最多65读/64gzip的intent，完成后保存该批统计。正常失败保存已完成读账及异常，已写文件保留；SIGKILL、磁盘拒写或owner未知时不保证FAILURE一定存在，原实验及最后科学cover不受影响。只有完整2021读、1984case和原counts一致后才写COMPLETE。不能把部分统计当新上界。

author本地AST尝试在进程创建前被exec环境拒绝（cwd unavailable），因此本交付不称5模块已执行AST或通过资格。随包stage_once在根批准后只做5模块ast.parse而不import，然后根单独派发唯一诊断owner；不重跑任何旧资格。
