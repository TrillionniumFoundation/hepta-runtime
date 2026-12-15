# 保留 Belief 与最后一步诊断

状态：完整有限程序已准备；本项真实数组扫描、六个 toy、模型、优化器与候选均为0。只在根审、实际输入/解释器绑定与一次明确 GO 后运行。

主入口 run_belief.py。五个 Python 模块中 audit_common.py、audit_view.py 直接保留此前已审原件；bound_inputs.py 仅将选择域固定为102文件；belief_core.py 包含 C_B 分组和 WAIT/REPAIR 一跳账目；controller 沿用既有单 child 外 owner 的控制合同，不创建新运输机制。

一次预算：1 CPU、512 MiB AS、CPU45s、science40s、alarm55s、外 owner60s kill/reap。输出准入256MiB。总 payload15MiB、每文件16MiB、公开1.5MiB；每个私有 gzip 8MiB，逻辑 JSONL64MiB。遇 cap/格式/身份异常停止并保留已经完成的原输出；不换输入、不扩预算、不自动重试。

输入：原26,181,794 B私有ZIP、原36,040 B manifest、原公开目录。读取六个全局所有者、32世界摘要、32 INPUTS、32 FORWARD，共102项28,019,993 B。只解包64项；其余128 private members只做中央目录身份覆盖，明确不读 VALUES/RISK。没有 checkpoint、H49、NPZ 或 packet 内容。

完整测量门：15066原 A score/action/mask、30132 teacher值、4529 tick5覆盖；32world全部完成。配对父节点取所有 WAIT 与 REPAIR 都合法的tick5状态。无法严格配对时保留 UNRESOLVED；输出 COMPLETE 表示有限测量完整，不代表 Belief 无缺陷或任何候选接受。

bank[7]只做源码依赖结论，原 FORWARD 没有保留逐行bank。本程序不会从hash、teacher或神经概率反推bank，也不会补跑forward。H差分秩与投影是另一个未来实验。

准备期间只读原源码和清单；未读新32数组。冻结 SOURCE_SEAL 绑定全部平面源。实际绑定模板须填绝对路径、同一个已存在解释器完整SHA、一个可用CPU与唯一输出父目录；控制和根审文件放source_v1之外。不得在未知 owner 状态下另起一次。
