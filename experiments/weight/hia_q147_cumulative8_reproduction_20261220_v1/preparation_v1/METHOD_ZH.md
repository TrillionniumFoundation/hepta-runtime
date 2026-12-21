# 累计八轮原生计算：独立 recovery reproduction 准备

## 当前事实

原 key \`wsp601614-q147-native-cumulative8-continuation-20261220-v1\` 已真实完成 189 次目标调用。原工具 exit 0、完整 RESULT / POSTCHECK / PROCESS 已逐字保留并发布；实际子进程 wait4 CPU 为 27.681356 秒。其 46 条 tightened-inner 负残差、KKT=false、R4=true 等事实保留。新环境中的原 /home/agent 工作卷目录缺失；已持久化的 functions 数据和 Git 文本中没有 final215.bin 或 x147 完整字节。没有据标量或 SHA 反向构造这些字节。

本准备不是“原件回收成功”，也不是把既有成功运行改称失败后重试。新 key 为 \`wsp601614-q147-native-cumulative8-recovery-reproduction-20261220-v1\`。只有根节点另行准入后才运行；当前新 native 调用为 0。

## 为什么保存旧数值模板

原 9 个科学源、166907 B inline payload、13535 B protocol、15 个输入、ELF 和数值 profile 都逐字复用。实际 runtime 的 Python / loader / libc / libm 四文件已只读核对，SHA 与原运行一致。新封套、claim、实际目录和父进程 receipt 使用新 key。旧 payload 内的 key、header/run-contract 与隔离研究 namespace 只作为固定数值模板，确保能比较包含 header、完整 x / lambda、scratch 和 trace 的整个末次输出 SHA；它们不是新执行身份，不恢复旧 claim，不调用旧 MCP owner。

若重写 payload protocol/key，则 header 和 run-contract SHA 自然改变，即使参数相同也不能声称完整输出与旧观察 SHA 相同。因此旧科学模板与新执行身份显式分离；不隐瞒工作被重复。

## 精确预算

复用既有首轮真实 26.bin 作为起点；新增 **重复 7 轮 / 189 calls**，不是继续到第 15 轮。原首轮 27 calls 不重复。若本次完成，相关实际调用累计为 27 + 189 + 189 = 405。新科学子进程仍是一次 shared 字节解码、189 targets、一个最终精确后验、一个完整 196 字范数、一次保存 dual 标量比较。没有中途选择、RN32、模型 body、Actor、DP、训练、矩阵编译或旧资格重跑。

资源不提高：child CPU soft/hard 45/46 秒、wall 60 秒、AS 1 GiB；内部 CPU 40 / wall 55，单 CPU、nice 15、单文件 4 MiB；父进程原 postfork CPU 10/12 秒、AS 256 MiB 和整体 75 秒条件保留。新父进程最终还检查 CPU <=10、wall <=75；超出必须失败，不用原运行成本替代新成本。

原 17 个 child artifacts 和 26,518,744 B 最坏保全账本不变。父进程另外仅保存新 FINAL_215.bin、FINAL_X147.f64le、BYTE_COMPARISON.json，合计上限 196,608 B；所有声明数据最坏 26,715,352 B，低于 32 MiB。原输入与旧观察不改，输出使用新独立目录。执行时若原 actual_v1 重新出现，直接停止，优先只读恢复。

## 新字节比较

父进程只在新 child 确实完成且原 17 文件完整收集之后进行比较。使用原已资格 compact_codec.py 的精确原字，验证 7 parts 和全部 379 保存对象 SHA。189 个 input compact frames 验格式；189 个 output 从原 seed 和此前真实 lambda 逐字重建并验证各自完整输出 SHA；不重新计算矩阵或原 input full-wire SHA，后者仍属于子进程已记录的 roundtrip 范围。

新最终原字先 create-only 保存，再比较旧已观察：
- final output 129224 B SHA 4198387d25f3734fdf67acea76b4eccbfe2abeb5ba40aeb5bb722b8572f8c140；
- x147 SHA 8ce44dd3633bbf11641ba52cd260da69955d14dc1bc5d83e5eabd43eb9d16355；
- lambda SHA cf116f4941406803fdea49cdeabdf2dfa19f6a43d57f0fbb8231fa517539f726；
- 完整无计时 POSTCHECK SHA 95bf53057d3e9819ea02e602e78f89c2db24028ddf493dd74643d9174b3da60f。

任何不一致、失败或未知都保全新原件和原旧结果，不自动再跑。即使全部一致，保全的是本次重复执行产物；旧原件丢失事实仍在。随后 RN32 / 原 46686 门仍须自己的完整新输入绑定和准入，本次不执行它，也不给质量、NDU 或生产通过标签。

## 来源和准备限定

原完整准备包已由 Library 恢复，72 ZIP 成员 / 71 manifest pins 逐字通过：
\`libfile_fde3_f-eb4e5cd400508191b2fd537331ac912d_8da960a3c0b48191a74898256d846263\`，
6584209 B / 69a9122f745332f5e8b13e1ee261fd47e38524c58de7f7720c231452c341403d。

新增代码仅父 carrier 的明确身份/成本绑定及字节比较器。当前只有静态源、AST 语法和原件完整性检查；没有启动 launcher、导入科学模块、调用 decoder 或加载 ELF。

