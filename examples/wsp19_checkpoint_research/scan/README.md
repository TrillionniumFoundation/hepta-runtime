# 官方 WeightCode SCAN 复现与固定消融

用户侧研究日期：2026-12-13；执行 UTC 日期：2026-12-14。

## 结果与证据级别

**真实执行官方发布程序，得到与论文完全相同的子模型参数哈希：新命令 2,563/2,568（99.8053%），旧命令 996/1,000（99.6%），只修改 803,975 个参数中的 257 个标量。** 这是官方程序 replay，不是 GPT 重新自主发现策略；没有运行 Qwen，也没有从该实验推断 HeptaTrader 收益改善。

官方来源：[论文](https://arxiv.org/abs/2611.25476)、[代码](https://github.com/Gen-Verse/WeightCode)、[发布 artifact](https://huggingface.co/datasets/Boom5426/WeightCode)。程序已知的规则是：把 jump 输入 embedding 放到 walk/look/run 的中心，把 jump 输出行设为三者输出行均值，再按旧命令 margin 设置一个 bias。中间四层 Transformer 保持原权重。

## 全部固定实验结果

组件顺序为 E、H、B。8 个组合及随机 seed 0/1/2 全部报告，没有选择最优随机样本。

| 实验臂 | 新命令正确数 / 2,568 | 新命令 EM | 旧命令正确数 / 1,000 | 旧命令回归 | 修改标量数 |
|---|---:|---:|---:|---:|---:|
| 原始模型 / no-op | 0 | 0.0000% | 996 | 0 | 0 |
| 仅 B（head bias） | 600 | 23.3645% | 996 | 0 | 1 |
| 仅 H（head row） | 0 | 0.0000% | 996 | 0 | 128 |
| H + B | 683 | 26.5966% | 996 | 0 | 129 |
| 仅 E（embedding row） | 0 | 0.0000% | 996 | 0 | 128 |
| E + B | 2044 | 79.5950% | 996 | 0 | 129 |
| E + H | 0 | 0.0000% | 996 | 0 | 256 |
| E + H + B（完整官方编辑） | 2563 | 99.8053% | 996 | 0 | 257 |
| 随机同 support/范数，seed 0 | 0 | 0.0000% | 996 | 0 | 257 |
| 随机同 support/范数，seed 1 | 9 | 0.3505% | 996 | 0 | 257 |
| 随机同 support/范数，seed 2 | 634 | 24.6885% | 971 | 25 | 257 |
| Adam，仅65条公开evidence | 0 | 0.0000% | 996 | 0 | 257 |
| Adam，evidence + 128条规则生成例 | 2450 | 95.4050% | 995 | 1 | 257 |

E 单独改动时收益为零，但在 H+B 已改动的条件下增益为 1,880 个命令（73.2087 个百分点）。H 在 E+B 条件下继续修复 519 个命令。三项联合的三阶描述性交互为 436 个命令。这解释了为何“单模块改动没收益就丢弃”可能漏掉有效的协同修复。它只说明该 checkpoint 的电路组合效果，不能证明 Hepta 的对应模块具有相同结构。

随机同 support/范数并不等价于有机制的修改：seed 2 新任务达到 24.6885%，但破坏 25 条原本正确的旧命令；seed 0/1 的新任务分别为 0 和 9 条。三个 seed 是诊断控制，不能据此估计随机搜索的一般最优能力。

## 新增梯度比较的预设与限制

两条轨迹在任何补充消融评分前写入 `results/ablations/plan.json`；实际训练数据哈希在训练前写入 `results/gradients/training_manifest.json`。两者固定 CPU、seed 0、float32、full batch、Adam、学习率0.01、100步、beta=(0.9,0.999)、eps=1e-8、无weight decay，只有已知官方编辑的257个位置可变。无 early stopping、超参搜索或按最终测试选择 checkpoint。Torch forward 在65条 evidence上与官方 NumPy forward的argmax完全一致，logit误差通过官方相对容差。

evidence-only 只用64条旧命令和1条jump primitive；这些例本来已全部正确，训练不能由此获得组合jump的监督。rule-augmented 额外使用由公开grammar生成的128条组合命令，固定从原 V_check 抽样；本新增实验明确把这128条当训练数据，而不再当验证集。V_select不使用。

两份训练数据分别有65/193个不同命令字符串，与最终3568条命令的完整字符串交集均为0；标签逐条符合公开grammar。运行前已做完整编码行交集检查，训练开始后又独立做显式字符串审计；原运行前manifest未覆盖。参考 `split_string_audit.json`。

最终固定100步的 rule-augmented 得到95.4050%新任务、99.5%旧任务。与完整直接编辑逐命令比较：新任务直接编辑独有正确 113 条、梯度独有正确 0 条；旧任务对应 1 / 0 条。它是新增小预算同support诊断，**不是论文的matched baseline，也不是最佳传统训练的上界**。两种训练支持位置继承了已知编辑，不能当作梯度法自己定位了257个位置。

## 容易遗漏的暴露差异

审计官方 `centroid_meanrow_floor.py` 后发现：它按公开grammar生成13,203条无jump命令、964条jump探针及964条替换探针，加64条公开旧例，合计15,195条 forward输入。无jump探针覆盖全部1,000条最终旧命令；jump探针覆盖299条最终新命令。**没有读取最终测试标签，但这不是输入完全隔离的发现协议。** jump asymmetry只用于打印诊断，不进入最终bias；最终bias用全部旧grammar输入的无标签logit margin。详见 `published_program_probe_audit.json`。

因此不能把该直接编辑与193条严格去重训练的梯度对照描述成完全相同的信息或计算预算。我们保留官方程序以保证忠实复现，并披露这项差异；没有在看到最终结果后改程序、lr、步数或支持位置。

## 计算、回滚与完整性

官方 replay 含下载和评估的 wall time 209.258秒；其程序 update部分 90.990秒。8组件+3随机消融为 420.469秒，CPU用户时间 982.657秒，峰值RSS 465.05MiB。两梯度轨迹及评估共 294.031秒、CPU用户时间 698.903秒、峰值RSS 1165.57MiB；单臂构建/一致性检查/训练耗时23.877与66.464秒。

全部使用CPU，未调用编辑LLM API、未使用GPU。这些时间不含原作者训练base和发现程序的成本，补充实验曾并行运行，不能把这些wall time当作公平硬件速度对比。CPU线程设为4；实际环境及锁定依赖见各cost、`weightcode_gradient_requirements.txt`和官方`uv.lock`。

恢复原始值后canonical参数哈希回到原模型，验证原子编辑所需的精确恢复材料；没有用“减去浮点delta”近似回滚。它只验证本地恢复一致性，不代表已实现Hepta生产发布或在线自动回滚。

源码commit `297c24db4b63c09a78d3552ac5f90865eaf95c9a`；官方子模型 `6c9bc3bdaf347dfb6c868a71f17506bea58ab51f82707f236692604dc34198a0`；方案SHA256 `01b0877fd0e97ae34e7c2f41453c3833f69aa7f00ece9c0a5d09d4f8fd3a4e06`。其余数据、程序、checkpoint及完整文件校验见`identities.json`与`SHA256SUMS.json`。

## 从新目录运行

需要git、uv和网络下载官方发布数据；CPU即可。将本包解压到新的可写目录，从该目录运行：

```bash
python3 wsp_scan_bootstrap.py
```

launcher校验包内文件，clone并锁定官方commit，运行`uv sync --locked`与`uv run weightcode reproduce scan`，然后重做固定消融、安装锁定CPU Torch并重做两个梯度终点及字符串审计。它拒绝覆盖已有工作目录。核心实验命令已实际执行且全部成功；这个打包launcher只做了语法检查，未从空目录额外重复整轮计算。

`official/derived_patch`保留原运行的已验证补丁；全量base权重与公开数据由官方runner按锁定revision下载，不塞入此小包。已有本地真实artifact仍位于原实验目录下。包内`per_case.npz`保存每个固定实验臂的逐命令预测与正确性，便于复核差异。

## 对研究结论的边界

[WeightCode原文](https://arxiv.org/html/2611.25476v2)的grammar-generated训练在jump达99.6%；around-right训练达100.0%，超过编辑89.6%。这些论文数字未在此运行。文献并不支持“直接编辑普遍优于训练”。`literature.md`记录截至用户日期核实的primary sources、失败案例和解析编译建议。

本包未完成：新的LLM自主发现试验、独立训练checkpoint上的程序迁移、Hepta真实时序收益/风险评估、Colab/Kaggle长任务、Qwen复现或GitHub发布。它关闭的是官方SCAN重放、组件因果诊断、受限小预算梯度对照及证据完整性这些具体项。
