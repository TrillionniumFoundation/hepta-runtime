# 私有完整证据包目录说明

本报告的完整私有包保存了本次执行需要追溯的实际输入、预冻结方法、四个拟合端点、六个随机控制、三基线、全部 177 世界输出、原进程失败与单独报告恢复。公开 JSON/CSV 只提供聚合与字节身份，不含私有模型权重或世界原件。

最终成员名单、大小与 SHA-256 由包内 `PRIVATE_MANIFEST.json` 冻结。没有列入的外部运行时不应被默认为已捆绑。

| 目录 | 内容 |
| --- | --- |
| `q147_joint_2x2_preparation/` | 全部实际拷贝输入、模型、世界、旧 H 缓存、原保护源、九模块研究源码、协议与审阅许可、run_v1 和 report_recovery_v1 |
| `q147_joint_2x2_execution_control_v1/` | 原启动收据、stdout/stderr、候选冻结观察记录、科学子进程 returncode 与 CPU/wall/maxrss |
| `original_recovery_archives/` | 恢复本次 177 世界、R3/E6、原 guard 和历史材料时读取的四个未改原私有 ZIP |
| `native_ridge49/` | 原生 49×49 推导源、协议、资格、六份实际输入输出、参数身份及成本、已声明依赖材料 |
| `independent_review/` | 数学/实现独立审阅、根报告恢复脚本、已完成的独立机制投影及其执行收据 |
| `public_projection/` | 详细结果报告、312 行指标、84 行成本、投影源码、来源与输出收据 |

`run_v1/REPLAY_FAILED.json` 和原 stderr 是应保留的研究记录；不要因为 `report_recovery_v1/RESULT.json` 存在就把原进程 exit code 改成 0。报告恢复与公开投影均不包含新的拟合、Actor、DP 或重新选择。

私有包提供数据与研究源码的完整证据闭包。Python/NumPy/Torch 的安装环境、HeptaRuntime 运行程序及其系统依赖不自动等于可随意在新机器复用的数值 epoch；实际版本、二进制哈希、线程和 FE_TONEAREST 绑定在原 `NUMERIC_PROFILE.json` 与资格材料中。不同机器的科学重跑必须重新满足相应前置资格，不能仅以文件名相同宣称相同执行。

只读重新生成公开投影可调用 `project_saved_results.py`，指向解包后的 preparation、control 和 native49 RESULT，使用新的空输出目录。原完整研究 `all` 不属于报告恢复命令，不能将运行它伪装为无成本的格式修复。
