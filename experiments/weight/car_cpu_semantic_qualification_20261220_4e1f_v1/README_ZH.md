# Car CPU 功能资格：通过前缀保留，整体因 CPU 上限失败

本事件是固定公开 diagnostic key=0 的一次后端语义资格，不是作者的 1,024 次质量重放。原唯一事件 `wsp-car-cpu-semantic-qualification-4e1f-20261220-v1` 在桌面隔离 CPU 环境执行；其子进程被 `SIGXCPU`（returncode=-24）终止，外层正确以 exit 1 结束。180 秒 CPU、240 秒 worker wall 与其他原门没有修改或重试。原 `RESULT.json` 和 `NUMERIC_PROFILE.private.json` 未生成，因此整体资格未通过。

## 已保存的实际前缀

`CHECKS_FRAME_SKIP_1.json` 包含两种 frame_skip 的累计 52 项逐字通过结果：18 项三臂 actor 与独立组合图、2 项原环境与观测包装 reset、16 项原环境与包装 step、16 项 reward 的 0.1 shaping 重建。`CHECKS_FRAME_SKIP_2.json` 是前 26 项快照，不能重复加总成 78 项。

三个权重臂是原始 PPO、按作者 prompt 舍入到三位有效数字而不编辑、公开 edited actor；均转换为实际 F32，原 critic 保持。记录中保存了每臂 14 个 actor 张量的实际 F32 字节摘要。这些小范围逐字相等结果并未替代最终数值映像身份、资源门或后置输入闭合。

原始 PPO 的 key0、frame_skip2 诊断循环确实返回了 256 ticks，完整 trace 49,823 B，SHA256 `41723e8bdaf2f63f98cc23e2136f6e1923c27d23df084324bd0f2669d5b05417`；末 flags 顺序为 goal/red/NaN/Inf/timeout，值为 `[false,false,false,false,true]`。RETURNED 在 finite 门之前落盘，COMPLETE 在 finite 门之后落盘，两份原件均保留。该单个固定诊断没有达到目标，不能推广成整体 PPO 成功率。

## 失败与成本

原 owner 完整 launch-to-exit 记录 wall **193.24268007231876 s**、父与后代合计 CPU **180.358966 s**，两者和内部成本不能重复相加。worker stdout/stderr 均为空；没有虚构缺失的 RESULT、RSS 或末尾计数。最后累计 CHECKS 已写出，随后到最终 profile/RESULT 落盘之间被杀，现有前缀无法判定具体停在哪一条 hash/元数据语句。

从已保存检查与固定源可推得本次已经走过三臂的 18 次 model.apply/18 次独立组合、32 次固定 engine step、4 次配对 reset 和一次 256 tick 原 PPO 循环。原计数变量只准备在 RESULT 中写出，该 RESULT 缺失；这里的逐阶段计量是基于保存前缀与源控制流的只读核对，不能伪称收到了 worker 最终计数表。没有参数初始化、训练、优化器或质量 seed 获取。

## 证据与下一步边界

完整私包包含原 6 成员 prelaunch（嵌原 88 成员输入和源）、8 份实际 worker 前缀、4 份 owner 原件、原 durable job 终态、version-bound 恢复回执和只读整理脚本。安装的 14,436 个常规文件及 4 个符号链接之完整 payload 另在原 remote full-install archive 保留；本包保留其原 manifest/lock/metadata，不冒称复制了整个 venv。

此次整理只读取保存结果，0 新 JAX/model/environment/optimizer 调用。任何收尾修复或下一次资格都须有独立身份、固定源与新预算审阅，原失败及其成本永久保留。作者 Car 1,024/1,024 质量结论仍未复现；也未开始本任务三臂的新种子质量实验。
