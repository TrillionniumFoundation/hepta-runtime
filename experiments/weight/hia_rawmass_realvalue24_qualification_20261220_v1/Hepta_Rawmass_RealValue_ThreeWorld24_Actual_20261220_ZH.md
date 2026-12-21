# 原始质量与 dyadic 值势：三世界真实24图原生验收

## 结果

唯一冻结请求已经完成：**24/24图、12,968个原生行、6,676条selected edges全部通过**。每张图的完整输出（包括4个66-limb工作区）与独立Python大整数参考逐字相同；只读输入、canary、完整u64返回和数值环境恢复全部通过。六个固定root/law比较均得到严格正的损失下界。

本结果确认旧单轮R1候选相对R3在这三个已曝光场景、两种原共同law下的亏损。没有创建或改善模型，没有把新的e6e85fcf单坐标候选带入本次实验，也没有更改先前46,686门和177世界的负结果。

运行由root唯一派发：exec 027a76 / session94903，terminal dc72b2 / exit0。科学key为 `wsp601614-rawmass-saved-potentials-threeworld24-20261220-v1`。实际child结束时间为2026-12-21 04:33:19 UTC，即 America/New_York 的2026-12-20 23:33:19。

## 固定来源与精确含义

两个原checkpoint身份分别为：

- R3：`90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff`。
- 原单轮native R1：`fcfcab250494f24bdbf63d086aa6b8246ac35e13f4978cfb432eb033feb29348`。

本次数据是原177世界中的3世界/1,621个不同状态。两policy×两law给出6,484个保存有理值；lower/upper模式产生24图和12,968个原生行。两law保持原 `independent`、`learned` 共同评估身份，不宣称是R1候选自己的law。

原evaluator b98f3c44…e1314 对终端0/4/5直接使用原F64 reward。运行已逐项完成4,414个selected terminal保存V/reward精确相等检查。Continuation保留每条原始F64 mass与fee，对正质量总和直接消分母，没有先把一般有理概率舍入为F64。完整输入中的world、状态、mask、动作、保存V和旧实际成功终态全部绑定到原字节。

本次从同一保存V固定构造 eta=2^-45、h=6−tick 的

`W = eta * (floor(V/eta) − h)`，
`U = eta * (ceil(V/eta) + h)`。

6,484次有界规范有理解析和floor/ceil对、12,968次潜势原字精确表示检查全部完成。没有改eta、重选世界、重选候选或重算价值DP。原生核心仍只接有限F64原字；一般Fraction值并未被伪装为F64精确输入。

对每行原生核精确检验 `sum m*(W_child−fee−W_parent)` 的符号；原正质量总和保证与归一化Bellman不等式等价。全部lower/upper行通过后，每个固定root的四张实际图才进入根比较。

## 六个严格根损失界

设 `L = W_R3(root) − U_R1(root)`。实际验收证明

`V_R3(root) − V_R1(root) >= L > 0`，

因而 `V_R1(root) − V_R3(root) <= −L < 0`。下表整数p是原输出原字；**L=p/35,184,372,088,832**。小数仅对已保存标量作显示格式化，不参与任何验收。

| 世界 | 原共同law | 精确分子p | L显示近似 |
|---|---|---:|---:|
| old33_08_train_07 | independent | 2091253724294 | 0.0594370056971 |
| old33_08_train_07 | learned | 2129564681370 | 0.0605258685871 |
| old33_10_train_09 | independent | 982044554442 | 0.0279113849741 |
| old33_10_train_09 | learned | 968794787086 | 0.0275348039362 |
| exposed128_iid_46 | independent | 16072217932 | 0.000456799907965 |
| exposed128_iid_46 | learned | 72037005208 | 0.00204741483026 |

三个局部读出诊断点的状态索引分别是23、4、62；本桥三个root索引均为0。已经独立核对case标签一致，但局部WAIT/READ次序、局部最小参数方向与整个策略的root值是不同对象。本次完整图验证没有使用三点方向改动模型，也没有将局部修复直接推成NDU收益。

## 实际调用与成本

| 项目 | 实际保存值 |
|---|---:|
| 复用原ELF加载 | 1 |
| 新parse / emit / link | 0 / 0 / 0 |
| 独立reference / 原生target | 24 / 24 |
| fegetenv / fesetenv恢复 | 73 / 24 |
| 只读mprotect / mmap | 48 / 72 |
| selected源行 / 源边单次绑定 | 6,484 / 3,338 |
| 原selected F64词恢复 | 11,090 |
| terminal V/reward精确绑定 | 4,414 |
| 固定整数root比较 | 6 |
| Actor / body / head / 新DP / 新law / 优化 / 训练 / RN32 / MCP | 全部0 |

子进程实际 **wait4 CPU = 1.150840秒，wall = 1.170286735秒**，maxRSS=57,648 KiB。固定30秒CPU/45秒child wall/55秒outer封套通过；AS=1GiB、每件FSIZE=1MiB、CPU8/nice15。没有超限后的重试。

保存阶段统计为：source admission自身CPU0.062966秒；固定潜势构造0.097974秒；reference累计CPU0.078638秒；原生调用累计CPU0.130567978秒、wall0.148436652秒；reference/native及case I/O合计阶段CPU0.635331秒。阶段存在包含关系，不能直接相加成另一总成本。24项native CPU计时均非零。这里提供实际观测，不宣称HIA比大整数reference更快。

父监督器写LAUNCH_RESULT时自身CPU观测0.158188秒、wall观测1.268279705秒；该快照不涵盖其后镜像与最终完整清单的末尾开销。完整科学child成本以wait4为准。rusage和抽样RSS没有冒称cgroup峰值。归档、静审、Git/Library交付、既往36资格构建均不混入本次child成本，也不称整个研究项目总成本。

## 完整原件保全

所有wire、trusted header、独立potential向量、reference output和native output（包含workspace）均已保留。固定原字主体16,166,688B。原completion列167件exec+claim原件、16,862,499B；加COMPLETION自身共168件、16,887,706B。root与本agent各自只读逐SHA/长度复核，并独立比较24对完整output/reference；没有重跑参考或原生算法。

完整私包保存原36成员准备包的全部原件、168件真实执行/claim原件、root四件准入/外部终态/完整字节复核，以及独立保存字节审阅。ZIP共215成员（214内容），未压缩payload18,215,969B。

- 完整私包：`Hepta_Rawmass_RealValue_ThreeWorld24_Actual_20261220_V1.private.zip`，1,518,404B。
- SHA-256：`2aa5e5bfbda87a63ce0d294570988966cd883d286f83c4a2cdcbda9df3f8b53e`。
- Library：`libfile_fde3_f-07478dc3aaa081918ae49316a6f4a700_8da960a3c0b48191a74898256d846263`，版本0。归档全成员逐字重读和本地Library身份/版本扩展属性均已核验。
- 新源已先正常CAS提交runtime `ed0352f5cc63d47c3d10a11d60ccdc0c84cfe7c4`，22文件196,793B完整读回。

## 准入边界与已闭合事项

本次闭合了已保存真实Fraction价值到精确dyadic潜势、再到原生raw-mass逐行验收及严格root损失界这一有限数据通路。它让验证器无需重新运行Actor或价值DP即可确认这个旧候选的失败事实。

原生四个source/whole-DAG/NDU/production标志全部仍为0。来源资格来自此次host完整字节、法则与实际终态绑定；摘要相同不会自动授予这些原生资格。这里未运行owner/MCP路线或生产策略指针更新。

资格仅覆盖固定3世界、两原共同law、两保存策略。没有扩展到完整177世界、candidate own-law、动态变law或全Actor原生化。零差或极小差值可能被有限区间宽度遮住；root区间未分离时只能保留未证明，不能据此改尺度或重新挑候选。本次六个原固定负root均成功分离，旧候选继续被拒绝；新的单坐标候选由另一独立实验合同判断。

主要机器证据在同交付白名单中的 `actual/RESULT.json`、`actual/LAUNCH_RESULT.json`、`actual/ROOT_ENCLOSURES.json`、`actual/COMPLETION_RECEIPT.json`、`review/ROOT_HIA_REAL24_ACTUAL_BYTE_REVIEW.json` 和 `review/AGENT_SAVED_BYTES_REVIEW.json`。完整输入与二进制原件使用上述私包；白名单不裁剪实际摘要或负结果。
