# 最新 Weight-Space Programming 一手研究补充

核对：America/New_York 2026-12-15。下列为作者结果，不记为本项目复现；Hepta实测另见CURRENT_STATUS和原始实验回执。

## 新增四项一手工作

| 来源 | 主要结果与限制 | 本任务研究决策 |
|---|---|---|
| [Sim-to-Real Policy Repair, arXiv2612.17806v1](https://arxiv.org/html/2612.17806v1)，12月11日 | 从训练/部署轨迹诊断动力学漂移，直接改小MLP。16组合中最好WSP结果相对20/200/1000轨迹PPO胜出16/15/12种；每LLM主设置一次repair，评价500episodes，不能说每种LLM均胜出。 | 分清输入单位、反馈延迟与参数缺陷；定位与幅度均须接受完整闭环验证。 |
| [Edits Without Abilities，作者报告](https://huggingface.co/blog/Misraj/edits-without-abilities)，12月2日 | 6任务12次编辑；英文OCR CER .67→.36，但数学私有准确率24.8%→19.9%/17.1%。更大预算不稳定，代理分数提升可能伤害实际能力。 | 保留Q-margin/Belief以外的NDU、风险与OOD否决条件。 |
| [WSP-Harness，作者源码](https://github.com/jpacifico/wsp-harness) | branches、activation patch、fork和footprint用于因果定位。作者10/25/50pass分数33.3/47.3/57.2%，设置不同于原研究；另有thinking-off 46→31.9%副作用，同配置会话30.8–39.4%变化。 | 因果探针需预算、paired比较及未编辑模式保护；工具存在不等于Agent使用了副作用检查。固定源码commit为5c770823de77b8849b4f6a696358c6ebd59653d0。 |
| [Biological Foundation Models, arXiv2612.02470](https://arxiv.org/abs/2612.02470) | 14M C2S中256–768权重修改可恢复未见标签，但同一LLM的marker-list在匹配误报下更好。页面日期字段与编号月份不一致，未擅自修正。 | 必须与无需网络的解析/规则控制基线比较，避免把规则编码全部算作“电路理解”。 |

## 对Hepta的可检验调整

以下是结合本项目结构作出的推论，未声称上述作者验证了Hepta。

1. Actor读取物化表和坐标，修改上游raw字段却不重建实际依赖可能无效。先输出有效参数图及可见信息边界；FPT正确、belief校准、动作排序和价值是不同断言。
2. 对固定law与V_A，验证所选动作满足r+PV_A−V_A≥0，再用DAG单调传播证明逐态不下降。跨tick同时修改时，不能直接套原占用d_A的单点差公式；尾部风险另验。
3. 策略标签和权重可实现性分开。当前固定标签约+0.000075的精确平均收益见证，在参考Q147盒内却被精确排除。下一步研究安全动作集合可实现区域和head-free价值上界。
4. 保留不编辑的决定。输入陈旧、反馈断流或不可见latent不必是权重缺陷。对不可行域给出证书，比重复优化同一域更能节省算力。
5. 父checkpoint不可变，提案在副本。真实F64写回后运行完整原程序；通过价值、风险、允许副作用和资源约束才采用。失败保留证据并恢复父身份。

## 复现边界

WeightLoop原18测试及seed17演示、九真实MLP七臂对照、Hepta A/Q/B/QB与LP-PG实测已有独立回执。新增四项工作的完整原模型会话尚未执行；源码审阅和结果表重算不能改称完整实验复现。后续以固定commit、原checkpoint/任务/预算、真实编辑和独立测试推进。
