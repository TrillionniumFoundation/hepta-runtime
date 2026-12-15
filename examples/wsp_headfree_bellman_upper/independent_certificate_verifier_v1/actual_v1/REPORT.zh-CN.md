# Bellman64 完整证书的独立代入核验

实际状态 **PASS_FULL_NONRECURSIVE_CERTIFICATES**。一次运行科学验收 4.089389421998931 秒、CPU 3.9752892639999997 秒；owner 退出0、已回收，墙钟4.182990301997052秒。没有第二次DP、solver、模型、图或native执行。

三个独立实现模块没有导入 producer Python。读入既有完整U后，按原状态正序直接重建 sum P*(U_child−原fee)，逐项核全部 **113374** Bellman不等式和 **30132** 选择等式/最早索引tie。另核 **30132** 原A Bellman方程、**30132** occupancy流方程、各law终端总质量及全状态U≥A。

同时核验64个私有证书的完整原SHA/gzip正文、全部原legal mask/严格DAG/normalized概率与费用、64根值、四组均值与等权总和。结果与原生产证书完全一致：A均值约0.15084984416714725，上界约0.30759003246039146，区间宽度约0.1567401882932442。全部精确Fraction保留在原结果中。

使用的是同一可信标准库Fraction，独立性来自不同控制流与代入公式，不代表另一算术库或另一次科学复现。原A机器前向/H/score first-tie仍沿用原权威证据；本次未重验固定单C标签字段、CVaR、未知世界、一般NDU或整个230件输出包。原已知law oracle也仍不是部署策略。

本目录保存全部 46 件原核验/owner/control文件，共 71840 字节；每件摘要列于 ORIGINAL_FILE_MANIFEST.json，原producer文件保持只读。验收关闭的是原有限normalized目标的完整Bellman证书核验，不是共同权重最优性或实际模型收益改进。
