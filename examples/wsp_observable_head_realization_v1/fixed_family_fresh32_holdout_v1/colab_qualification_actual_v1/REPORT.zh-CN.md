# Fresh32 Colab 资格检查与数值环境观察

固定的 31 文件源码在 HeptaCompute 管理的 Colab CPU 运行中完成 18 项纯资格检查，科学阶段 wall 0.1571911309999905 s、CPU 0.045775198 s；唯一 child 退出 0 并已回收。检查覆盖 stored-word 六个子集、非偏置修改拒绝、first-legal/tie、physical signature、先混合后 CVaR、分数边界原子及五项固定门槛。没有读取模型 checkpoint、生成世界、抽取随机种子或执行 forward/DP/训练。

独立归档检查核对 65 个原始成员（147,908 B）、31 个冻结源码文件与 18 份原始检查回执。根 agent 对 Git 中五个完整捕获包再次逐成员核对 SHA256、长度，并连接原云端 receipt 和原冻结源码 manifest。全部捕获包已保存到 heptatrader 私有研究分支 c458c68880d2e79b52f8f7a12bdfc9f454b38807。

实际 Colab 为 CPython 3.13.18、NumPy 2.4.6、OpenBLAS 0.3.31.188.0，单 BLAS 线程与 CPU0。冻结 evaluator 要求 NumPy 2.3.5，因此目前尚未进入 FREEZE、ENTROPY 或 EVALUATE。资格成功不等于数值环境获准；观察文件也不包含完整 NumPy core / BLAS 二进制哈希，不能充当完整 numeric contract。下一步以官方固定 SHA 的 wheel 在隔离目录建立 2.3.5 环境，实际读取完整数值身份后再冻结一次性留出实验。

原管理作业 collect 回执为 COLLECTED，输入全字节已验证，产物完整；原任务独占的 kernel/runtime release 回执为 released（2026-12-15 19:10:56.694159 UTC）。没有重投原作业。

原 archive: 71,367 B，SHA256 `7db6017acb05d02559e456b739118bf44590dd858af24ed5167576bda53b5e72`。原 receipt: 9,462 B，SHA256 `b475e7aff5b4638be517b30739abceb4998ad728e10b2678acd4c9f938dcf120`。

本次仅关闭云端资格、原件留存和释放验证；新32世界质量比较仍待执行，不把已有32世界重复计作新留出。
