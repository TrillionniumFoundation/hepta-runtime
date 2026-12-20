# B49 条件回滚首次执行：真实结构拒绝

本次唯一正常 desktop process_start 已返回 exit 2 / failed，job 为 1a2950da7f9-d253-a7e。它不是未知会话，也没有超时。新候选未生成；固定 b980 工件已经由一次 49 词 HIA patch 产生并完整核对。保存质量校验开始一次但未完成，因此没有触发 inverse，没有把技术错误当作已经验证的 86 次回退。

## 失败原因和已完成效果

新 validator 错误地要求全部行身份都有 design161 的四个字段。原 199502 B ROW_IDENTITIES.json 的 SHA 仍为 532c35ffc953b190090b15266cda62008c927a29b4ce04ea2cfd5e6e21c7e5f6，完整来源未变。前 1387 行 design161 为 domain/global_state/state/world_index；后 901 行 fresh128 还保存 source_policy/world。原数据有效，这是本次新实现的结构校验缺陷。

错误位于 complete bound row provenance。根据冻结源码和元数据，首个应被拒绝位置为 1387；这是源码推断，不是额外逐行执行计数。原最终 saved_quality_integer_rows=0 表示零次完整验证返回，不能解释为此前完全没有处理任何行。

实际执行计数为一次 MCP、一次工具返回、一个 49 词原生 receipt；保存质量尝试 1、完成 0；restore 0；模型、argmax、DP、训练、新 build 和旧资格重跑均为 0。候选工件为 wc1_858717eca24534568ba7bf371a07151b34250bc7c284a987c00415339ac414ee，完整 17592 B 与固定 b980 candidate 相同，原 BP4 全字节不变。原 MCP 正常 EOF / returncode 0，控制器因资格未完成返回 2。

## 原件和成本

原 owner 生成的 quiescent ZIP 为 443791 B、62 成员，SHA cd796f276498ccc1319b0bfe647405c74e82ee07399cf56a6e6693632cd4c7cb。七个带相同 version 的 bounded binary_read 分片已全部回收；逐分片 SHA、完整 ZIP SHA、全部 62 个成员和候选工件原字均独立核验。保存完整输入、代码、审计、journal、工件、失败 traceback、stdio 和原 job 终态。

控制器保存 parent CPU 1.545950358 秒、reaped MCP child CPU 0.389888 秒、driver wall 35.531967875082046 秒；归档前 cgroup cpu.stat usage_usec 2282060、memory.peak 323063808 B。前两种 CPU 与 cgroup 的覆盖范围重叠，不相加。该 cgroup 快照发生在最终归档前，不冒充整个 job 的最终总成本。事后 exact unit 的 system/user 只读查询均 not-found，因此无法从该入口补足最终 cgroup 总量；durable process terminal 已确认 exit 2、日志完整持久且未截断。

## 最小修正方向

原请求不重发，不重新 patch。保留上述失败和原不可变候选，新的 continuation 只允许 domain-aware schema 修正后重新验证同一份保存结果，再根据实际保护门拒绝调用剩余的一次 inverse。design161 保持四字段；fresh128 保持六字段，并检查原 source_policy 与 iid/ood 世界名值域。原文件 hash、行顺序、动作、标签、保护门和 5/86 事实不改。

新续验需 root 重新审阅完整源和预算。累计计数必须保留原首次部分工作：若续验成功，整个链为两次 MCP 会话、两次保存验证尝试（首次部分失败）、总两次 native 49 词编辑；不能写成一次无失败的成功会话。继续只在隔离研究 owner 中创建不可变恢复工件，不改变生产或 incumbent 指针，不声称 crash recovery。

原 PAIRED2288 对该固定候选的质量拒绝仍有效，功能修正不构成模型质量改善。

