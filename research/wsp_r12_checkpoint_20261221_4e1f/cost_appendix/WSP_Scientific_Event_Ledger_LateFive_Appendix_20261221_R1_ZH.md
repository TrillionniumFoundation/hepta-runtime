# 五项后续完成事件：独立成本补充

日期：2026-12-21。此文件追加有限成本信息，不覆盖或改写旧账本。

旧账本为33941 B，SHA256 `1b144b83817adffb12a148d4799d0b06694970fed5a365de42c4093619d72fe8`；旧有限已知合计保持 **192.475646646 CPU秒**。

## 固定五项原回执

| 事件 | CPU秒（9位小数） | 只取一个原字段 |
| --- | ---: | --- |
| HCSN aligned128 固定全因子事件 | 21.578439186 | combined_CPU_seconds |
| HCSN 已保存全因子交互分析 | 0.745052004 | combined_CPU_seconds |
| 固定149支持迁移与相反行精确诊断 | 17.640812767 | additive_CPU_seconds |
| 固定43行残差与原盒精确诊断 | 1.789797530 | additive_CPU_seconds |
| 固定读出四组合完整盒优势诊断 | 0.350215249 | combined_CPU_seconds |

新增五项为 **42.104316736 CPU秒**；与旧有限合计相加为 **234.579963382 CPU秒**。这是所列20项有CPU记录事件的有限合计，不是整个研究或Agent总成本。

## 计费口径

每项只加一次owner自身与已回收child的combined/additive字段。JSON保存原数值文字、完整回执SHA及组件；组件仅用于解释，不再次求和。aligned128另有cgroup采样，它与owner树重叠，所以不加。worker、外层wall也不相加。

aligned128采样从owner入口至最终身份和输出manifest，排除最后owner JSON及外层launcher。两个HCSN分析事件包含owner启动与已回收child，排除最后有界owner写出和外层launcher。两个NDU精确事件从owner main开始，包含最后日志和身份hash，排除owner导入前缀与最终回执序列化/fsync/print；不是整个主机或cgroup资源证明。

九位显示由原JSON十进制文字以Decimal求和后舍入，原值完整保留；这不提高操作系统采样精度。精确文字新增和为 `42.1043167359999996`，累计和为 `234.579963381999992906`。

NDU九事件272.331472520秒是另一条重叠累计，**不再相加**。Qwen CPU/token、Agent总成本/token、全任务CPU及聚合wall继续为null，未知不是0。此补充固定五项，不包含稍后预测直方图或新的云端尝试。

## 原件和重建

完整私包保留旧账本和五份owner回执原字节；公开投影只含必要身份、成本与范围。`source/rebuild_late_cost_appendix.py`仅用标准库核验六份输入SHA、读取JSON和合计成本。解包后在该目录运行 `python3 -I -B source/rebuild_late_cost_appendix.py --root .`；已有输出只允许逐字相同，不覆盖不同字节。此脚本不导入研究程序，不运行模型、Actor、DP、LP或native。

factorial interaction的原回执event key以r1结尾，虽然收集目录名为r2；这里保留原身份，不擅自改名。
