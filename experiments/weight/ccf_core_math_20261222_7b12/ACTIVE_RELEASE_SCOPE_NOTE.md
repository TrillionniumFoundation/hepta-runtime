# 活动进程与磁盘源码的证据范围

CCF 主报告所引 model.py（eb1603de...）及 resident_model.py（5d4c0dc6...）来自已读取的 release566298... 部署目录，证明该目录内的 Python mask 语义及其与固定 Git 源的一致性。

后续只读检查发现，当前活动 controller 的 ExecStart、WorkingDirectory 与 PYTHONPATH 指向 release08082d...。因此上述二源不是活动 worker 已实际使用的源码证明，也不构成 HIP 路径的执行资格。活动配置→worker→backend 的绑定由独立 Pocket4 追踪报告继续核验。

本目录 CCF 资格没有运行模型或修改 adapter；关于矩阵输入维、显式参数桥接及父/base 参考的推导仍是条件性的适配分析。以 heptatrader PR546 的最终 active mapping 报告作为活动路径依据。
