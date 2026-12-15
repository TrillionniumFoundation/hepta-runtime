# B4固定共同权重：192次HIA原生主收益／尾部风险验证

日期：2026-12-15，America/New_York。唯一科学H作业 `1a27aabbef6-10ced-1e0b3` 成功、exit0、direct child已回收。固定候选 ordinal4 的证书状态为 **CERTIFIED_FIXED_LAW_B4**。这补上了已得到开发集正收益并已实际native正／逆编辑的B4，在原生有限算术下的主目标与尾部风险证书；仍只覆盖原32个已曝光世界和两种固定law。

## 结果

科学验收wall **10.009385463秒**，CPU **6.296745760秒**；owner post-log-fsync wall10.113118696秒。192次native调用全部返回，共90396个输出状态。全局64根平均主目标增量的保守区间为：

**[0.021159553130950, 0.021163473998989]**。

此前完整Actor／精确DAG回放的增量为0.021161513992041，位于该区间中。下表只是原精确有理数的15位小数展示，不把截断十进制重新作为证书端点。

| 16根等权组 | 主目标增量区间 | lower-CVaR5%增量的保守下界 | ES0增量区间 |
|---|---|---:|---|
| IID independent | [0.012183245430388, 0.012187166298427] | 0.032231655081505 | [−0.003206418857925, −0.003204280541293] |
| IID learned | [0.012115566286188, 0.012119487154227] | 0.032912058687157 | [−0.003232201381920, −0.003230063065289] |
| OOD independent | [0.029757893858324, 0.029761814726363] | 0.053330940486387 | [−0.012617801533130, −0.012615663216499] |
| OOD learned | [0.030581506948899, 0.030585427816938] | 0.057311287483914 | [−0.013508216600005, −0.013506078283373] |

四组主目标都严格为正；四组CVaR改善的证书下界为正，ES0的证书上界均为负。CVaR列是保守证书，不等于原精确回放的CVaR增量。原来的四个个体根主目标下降事实不变；这里不是逐根、逐状态、未知law或实盘的安全保证。

## 固定身份与调用边界

候选B4 canonical SHA256 `b1e2e119807edd99dd1d0ab26ad703085cbdc701e2d92e1dd4aa63bef21444e8`，gzip SHA256 `fefd525e2057242ece9e8dd4eff2774f358d50d88e0f5f35930b7f50d46ded74`。它仅改fit53网络READ偏置。原生参数patch／inverse的两次调用已经另有完整实测，本次不再改权重。

使用已资格化的48544B原生像 `318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5`，入口 `wspndu_q32dag_f10`。原ABI3和78-call资格按原字节复用，没有重复资格。Python只负责输入绑定、编码、保守界与结果接线；不能称完整系统已经全HIA自举或生产Agent闭环。

| 调用类别 | 次数 | 所验证对象 |
|---|---:|---|
| primary | 64 | 同一B4策略，原stored reward与原edge fee |
| LPM at τA | 64 | 原A每组混合分布5%分位点下的候选短缺期望 |
| ES0 | 64 | 候选相对0的短缺期望 |
| 合计 | 192 | 32原世界×2固定law×3目标 |

原科学29件源码逐字保持，source seal为3429B/cbe78a7d19241a5207358c0b2d9282d5c20489e15942cf1c7f89adc6625c3da1，协议8192B/28bc1801ed76f23b1941ae28082707385de773c72b0910385a7eb546e0ae7bf1。

[完整科学源](https://github.com/TrillionniumFoundation/hepta-runtime/tree/92addd6a1ce627ba5df6c75a79b078aaf99ef38c/examples/wsp_native_lpm_cvar_b4_v1/native192_source_v1)；[实际staging、原绑定及冻结GO](https://github.com/TrillionniumFoundation/hepta-runtime/tree/7f6b3531c2010739d8c96281832d31d2daf24498/examples/wsp_native_lpm_cvar_b4_v1/native192_actual_workflow_v1)。

## 为什么尾部证书成立

令X为预定策略在固定law下的绝对收益分布，α=1/20，LPMτ=E[(τ−X)+]。下尾CVaR满足：

$$\operatorname{CVaR}^{-}_{\alpha}(X)=\sup_{\tau}\left(\tau-\frac{1}{\alpha}\mathbb E[(\tau-X)_+]\right).$$

因此只需在事前固定的τA，给候选LPM一个有效上界U，就有候选CVaR ≥ τA−U/α。与原A的精确CVaR比较即可得到充分的非下降证书；不需要在native内重新搜索分位点或拟合分布。ES0同理直接是τ=0的LPM，上界不大于原A即足够。

本实验的hinge先作用于终端Bernoulli两个收益原子±1减原累计charges，再求期望。continuation的LPM即时项为0；不能用hinge作用于平均收益来替代，也不能把累计fees再扣一次。primary与risk mean之间的eta、原terminal reward舍入及当前charges校正逐项绑定，共30132行。

S16和Q32是事前固定的。统一primary误差界8420/2^32、LPM／ES0误差界4592/2^32；原概率按逐边量化保留重复child，乘法nearest-even舍入计入误差。全部192个packet准备、图／fee身份和幅度检查，以及60264个正支持零值归纳行，均在首次FFI之前完成。

两个OOD组τA精确为−23598862047421399/18014398509481984。原支持归纳证明候选在该阈值下的LPM精确为0，native结果也为0。零误差结论来自**调用前的支持证明**，没有从“观察到整数0”倒推实数误差0。IID的τA固定为−19/16，仍使用保守非零LPM区间。

## 独立复核与原件

root使用另一份JavaScript BigInt实现完成 **118项独立汇总检查**，直接连接原Stage B的64个根、各组原分布指标和B4身份：四组原收益包含、全局区间平均、τ−20U公式、CVaR下界与原精确CVaR关系、ES0包含与符号、固定计数、H终态及owner均通过。该审计**没有独立重建全部192个packet或再计算90396个native输出状态**；其范围明确写在审计结果中。

原科学运行对primary和ES0各30132个状态做了原精确结果包含检查，对LPM做64根包含检查。它也保留了全部192组输入.bin、输出.bin、CERTIFICATE与INTENT／RETURN／CERTIFIED记录。

原件留存单独H `1a27aad4ca4-10ced-1e0ce` succeeded/exit0，wall0.549282927秒，只复制、校验原字节。完整 **1164件，7822997B**：

- 1157件scientific evidence；
- 6件原owner文件；
- 1件原control binding。
- 公共目录587件572993B，存储封套84104B，SHA f0152fc4fb31c5c4252be65a11d9b85ee545b4c0352dc99757ae32e9bfd0405b。
- 私有目录577件7250004B，封套430664B，SHA 0b9893e210b5f1562c475b38b1ddb12402e13129fa7fb7810604288276948456。

留存程序逐成员读回核SHA，root又完整读取两个封套核SHA；没有重算科学结果。所有私有payload仍保存在HeptaTrader私有研究分支。原RESULTS33781B SHA d283260b960a9e3d343b7b53b01a103b1a34f411475e2a79c22fbc7f1007d986；原MANIFEST142279B SHA 0e58fa966235cfbde8a36ec8cba6849b7a95ded3a2013a8abe2fc45425b96db2；原COMPLETE1384B SHA d5450f0d77fa994572f6670ea7176b46a0431c1a1e0f12a4e6a5d0edcc81137e。

## 成本与剩余边界

本轮 **0新模型forward、0权重decode／edit、0H捕获、0host value/distribution DP、0梯度、0solver、0新世界、0阈值／scale搜索、0native重试、0生产采用**。原输入归档读取、图结构检查、packet编码、残差／包含与有理数汇总均已计数；“0host DP”不能被理解为没有主机计算。

这项完成的是固定开发域上B4的native价值与尾部风险接线。新留出、同支持训练对照、Belief表示修复、pocket4 Laya大模型实际前向与目标语义、生产HeptaRuntime model-NDU schema、持久化controller和所需dev环境验证仍是独立开放项。native证书不将原synthetic-law评价升级为未知市场收益保证。
