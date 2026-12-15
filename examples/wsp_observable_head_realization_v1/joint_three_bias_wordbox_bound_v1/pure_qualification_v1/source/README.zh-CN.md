# 三偏置设计 v1 的一次纯资格源码

本包只新增 qualification.py 和资格合同，不改变先前冻结的 wordbox.py、bound_certificate.py、bounded_oracle.py。原 24 项名单及顺序完全保留；这里尚未运行 Python、AST 或资格。

计划一次检查 24 项，实际预期 synthetic DP=3、状态更新=9、动作=14、边乘积=6。非 Hepta 合成图，不读取真实 world/checkpoint/已有实验数组。binary64 运算计数严格记录所有 add_word/round_word 函数进入（嵌套也计）：预计 64+71=135，上限 512。词解析、key 转换、二分期间的 value/from_key 调用另计且上限 4096，不能混写成 0 运算。

第17项构造 identical-view 共享 bias 的反例：放松策略在前一状态选1、后一状态选4可得1；任意共同 bias 在相同 view 中必须选相同动作，两种共同动作的根值均为0。这说明 statewise upper 不等于可实现策略。第18项含全负值；第19项把未归一概率2/6与正负 fee 先准确归一；第20项提供故意违反上界的不等式。最后4项检查覆盖、缺失/重复/孤立节点、错误剪枝和未完成子节点继承上界。

每个通过的 case 与每次合成 DP 意图分别 create-only 写入并 fsync。正常预计30个资格证据文件。源入口早期失败、磁盘拒写或硬 kill 不保证 FAILURE 可持久化；owner/stdio 仍需原样保全，不换 key 自动重试。

root 将绑定唯一 Python、原3模块完整字节与新脚本，再给实际资格请求。Python -I 不能默认依赖脚本目录在 sys.path，协议给出明确 runpy bootstrap。CPU单核、256MiB、soft10/hard11秒、测试验收18秒、owner总20秒；原模块/原资格不重跑。

资格结果只覆盖合成算术与证书控制，不能关闭真实 t 捕获、全 Actor 算法族或 libm/BLAS 证明义务，不能作为真实 B&B 已执行。
