# 实际 ACT 可达性与 NDU 权重编辑

本目录汇集 2026-12-20 的 4e1f 本轮新增实验。实际 pocket4 Laya、Fit53 Q/Belief 和 NDU 产品递归是不同计算图。**当前没有新泛化、交易收益或 reference 之上的 NDU 增益。** 不把文件生成、求解器返回或某个 CE 下降当作修复完成。

## 已完成

1. 核验实际模型、权重、允许编辑层与训练队列。观察时训练子进程为 0；latest 产物 NO_FORWARD_TRIAL。基座参数元素 321,908,995，另有三个 temperature buffers。
2. 固定真实 72 行 hidden/logits，完成 30 臂直接编辑、PGD、标签置乱和同范数随机对照，所有候选重载及 Python 字节恢复成功，全部 ACT=0/40、成本=0.5。
3. 推导固定表示和原 ACT 预算下的决策不可达界，另核对 400 个正负对。允许的最大 margin 变化约 14.84，正确行距门仍至少缺 1612.46；理想实数参数集 AUC 上界 0.46。这不覆盖修改上游表示后重新生成 hidden。
4. 原部署源码另完成 20 tests、四臂原 ACT 图、原决策门和完整三层预算检查；详见相邻 laya_act_protected_edit_20261220_4e1f。本目录小头诊断不替代完整图。
5. 另一 Joint196 设计完成解析可行射线：36,348 原约束严格通过，相对 parent 的头范数下降约 0.06774%，相对 reference 的 26,904 项值全相等，新增 NDU=0。源码和报告在 private-ci 研究分支发布。这没有解决另一固定 H/Belief/Q147 2288 标签问题。

## 文件与复现

| 文件 | 内容 |
| --- | --- |
| POCKET4_ACT_HEAD_REPAIRABILITY_20261220_ZH.md | 实际 checkpoint、可达性、30 臂、校准与排序、原 Torch 四臂 |
| NDU_EDITING_DECISIONS_ZH.md | 计算图、严格保护条件、参考价值条件、六机制与原生合同 |
| ACT_TEMPERATURE_AND_OBJECTIVE_ZH.md | P90尺度与成本门、scorer到ACT的真实数值依赖 |
| PUBLIC_ACT_SUMMARY.json | 公开聚合，无逐行特征、标签或参数数组 |
| action_head_diagnostic.py | 冻结输入 SHA 的 30 臂实验 |
| posthoc_temperature.py | 已暴露数据的事后温度诊断 |
| posthoc_pairwise_reachability.py | 成对 margin/AUC 界 |
| ACT_Diagnosis_20261220.svg | CE 与不可达门槛图 |
| plot_act_diagnosis.py | 从公开聚合重建图 |

原数字输入、实际候选与主机回执仅放私有交付。脚本需要授权输入。40 标签早已暴露，不重新随机分割后称新测试。单头 PGD 不是重新训练全网，不能泛化为直接编辑胜过全网训练。

## 最新方法与本轮复现范围

- [MIT Weight-Space Programming](https://rikiyat.github.io/blog/weight-space-programming/)展示 Agent 定位结构/循环问题并修改权重；作者性能没有计为本轮 Hepta 实验。
- [Weight-Space Toolkit，2612.22773](https://arxiv.org/abs/2612.22773)：固定官方版本重查 35 个功能测试，并检查预算字段与保护合同。没有重现作者全部 222 次 benchmark；见相邻 wsp_toolkit_contract_review_20261220_4e1f。
- [ICRL，2612.24990](https://arxiv.org/abs/2612.24990)：固定上下文的策略参数/FiLM 折叠可借用；六组折叠算术检查不是官方 benchmark，上游训练仍有梯度。
- [Theta，2612.25075](https://arxiv.org/abs/2612.25075)：权重潜变量生成/优化不是全程零梯度。仓库旧实验包含 500 步 latent Adam；本轮只读核对其已存输出配对审计。
- [WISP，2612.29333](https://arxiv.org/abs/2612.29333)：少量实际 rollout 的策略修复；[项目页](https://um-arm-lab.github.io/wisp/)代码尚未公开，未运行其官方实现。
- [REA](https://github.com/morluto/rea)：借鉴工具驱动的检查、规划、执行、验证、恢复组织，不将它当作现成神经权重优化器。

近期工作包含预印本，应按当前发表状态解读。闭式线性代数、解析梯度、潜变量梯度和传统训练分别计数；Agent 规划、原激活提取、失败候选、设备 I/O 和数据等待计入总成本。

## 累计研究与本轮分界

开始审阅 private-ci main 9b849ab 与 WSP a0555bae，期间观察到新研究提交 093ed0d。其 frozen2288、旧 Theta 配对和 X85 hidden 数值差异见相邻 wsp_latest_commit_review_20261220_4e1f，均属于其他轮已存在成果。本轮 R3 的 reference 已有 charge 表示删除；新增仅为 binary64 Q147+Belief49 头部编辑。不同精度、参数族、中心和数据的结果不能相互替代。

## 尚未闭合

本轮后续已完成[实际HIA双张量事务](../hia_act_cohort_actual_20261220_4e1f/README_ZH.md)及[扩大统计量变化范围的条件界](../laya_act_upstream_box_bound_20261220_4e1f_r1/RESEARCH_REPORT_ZH.md)。前者完成精确编辑、幂等请求和完整恢复；后者只在所列理想图、半径和anchor误差条件下成立，尚不覆盖全部原浮点准入候选。两项结果均不代表模型质量或NDU提升。

当前应优先有证据地改变表示、联动上游参数或重新定义有数据支持的目标，然后在候选冻结后取得未暴露评价。还缺 reference 之上的新增 NDU、等总成本训练比较、完整 F32 合同和规划/质量门的 HIA 原生覆盖。原 HIA 历史资格与本轮 ACT 双张量事务另行记录；Python 恢复成功不自动成为原生回滚证据。
