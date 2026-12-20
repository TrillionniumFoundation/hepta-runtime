# Fresh16 R4 独立只读审阅

结论：源与依赖可以进入 root 最终签发。当前待签协议仍为 PENDING，未执行科学计算；必须先固定最终批准记录、最终协议 SHA 和 Library 准备包，再启动唯一一次事件。

## 绑定与工程变化

已逐字核对 11 个 source、47 个 input 的全部大小和 SHA，全部通过；10 个已声明数值镜像当前读回一致。父模型、reference、R3 和 LP326b49…均为既有冻结字节。旧 LP accepted=false 保留；四臂中的同一 LP 候选依据独立固定候选验收 3fe8efa…accepted=true 纳入，未替换或再优化。

与先前已审的 R2 文件直接比较，evaluate_fresh16.py 的 main AST 完全一致；唯一变化是 preflight 总输出从 1 GiB 收紧至 256 MiB。supervise_fresh16.py 两处同步收紧 RLIMIT_FSIZE 和最终输出断言。其余八份已审 source 字节不变。新 run_derived_analysis_once.py 固定一次分析子进程，等待真实退出后统计包含最后 Evidence 写入的 CPU、wall、RSS、输出大小。其监督者自己的时间明确止于回执准备，不夸称已含自身最终 fsync/退出。

实际 R4 启动门是 **2 GiB 可用空间**，不是已放弃 workspace 草稿的 512 MiB。11:37:49 America/New_York 的只读观察为 5,149,200,384 字节可用；run、两种 launch marker、supervisor result 与 analysis 输出均不存在。此观察不是原子快照，正式 preflight 会重新核对。

## 科学设计与边界

候选和全部依赖批准先于唯一 131072 字节熵带；每个 16 字节 seed 使用无符号 big-endian，已绑定 PCG64、Generator、SeedSequence 镜像。保留完整 4080 历史排除账本，33 个旧 design 均已覆盖，只拒绝历史命中，保留同批重复，不按结果挑选或补抽。所有 8 IID + 8 OOD world 先冻结，再调用原完整 Actor、原两 law 和 exact DP。四臂与 parent/reference 端点不变，LP−R3 是预先固定的输出后处理，读取原 exact values，不再 forward/DP。

本审阅使用标准库读文件、SHA 和 AST；未 import 研究模块，未运行 preflight/generator/Actor/DP/分析/native。全部新科学调用为 0。该实验只描述模拟世界；不产生 Trader 未来数据、线上晋升或收益保证。

完整绑定、资源界、全部 58 文件和 10 镜像核验见相邻 JSON。待签协议 SHA 788cc8d978c6e111d4d413f17741c634a960d088974cf5c35fbaaca87a487c89；source manifest 44b14649865d6d9a1d620b286b76fa63f1acae1bcfa7d282912bbe67413ea90c；input manifest cdf6095fb6e9afc48350c0e75b314e2e52f2e9eea15786d0e7f2041c0be6bde9。
