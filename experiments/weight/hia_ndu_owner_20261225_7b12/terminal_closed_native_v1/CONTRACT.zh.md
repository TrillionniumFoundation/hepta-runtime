# 59 算子闭单元终端风险门：原生验证协议

本阶段绑定 math/terminal_closed_box_v1 已完成的三路静态资格：Q16 Core 59 算子，闭 floor cell 在原输入端点裁剪。这里采用原封 Hepta 62649 与既有 `cmov_scalar` v3 机器计划，只生成一个正例 object/ELF。64 算子及原验证器限制不变。整个阶段与线上 MCP、参数 owner 及生产采用分离。

## 固定有限工作负载

从已保存的 5,680 行静态回执逐行验证输入、顺序、来源和 SHA，再提取其中全部 2,599 行 Q16 输入及已观察的正确输出。追加原静态协议的两个固定见证，总计 2,601 次实际调用；没有新随机数、世界、Actor、DP、梯度或参考公式执行。单批、零预热、一次重复。小尺度 2/4/8 的 3,081 行不计作本阶段 Q16 机器执行。

非法输入返回值 7→0、遗漏 fee/eta 最后单元裁剪是两个原定错误 Core。有限原生见证分别应得到 7 和 0，而错误 Core 原记录分别为 0 和 6。两个错误 Core 不编译成另一个可能同样自洽的程序；它们连同正确 Core 分别与同一正例 object/ELF 比较，检测错误的 Core-to-image 声明。

## 三次独立、有限的证明尝试

仅使用原封 `validate_safe_core_artifact`、profile 1、三个原 ABI 前提及原五义务。每一声明的五义务合用 15,000 毫秒，不是每义务各 15 秒；最多三次入口、15 次 solver check。正例只在原五项全部符合 SAT/UNSAT/UNSAT/UNSAT/UNSAT 时证明。负控应在最后的完整结果关系被 SAT 反驳，前四项仍须正确。UNKNOWN 原样保存，禁止复跑、替换查询、分解后冒充原结果或加时。

旧 49 算子程序的全部证明都不授予新 59 算子程序任何资格。这里只复用原封编译和检查接口。Z3 必须恢复原 4.15.4、全部冻结 Python binding 文件及 libz3 的精确 SHA；缺包时证明阶段在派发前拒绝。软件获取成本独列，compile/native 阶段可以独立完成。

## 唯一执行与持久化

每阶段分为 prepare 和 execute：先只写 INTENT 与全部源/依赖身份，并把该包实际保留到 Library；已确认的文件 id 和精确包 SHA 写入 DURABILITY 后才能唯一派发。DISPATCH 是 create-only 的不可重用标记。丢回复、超时、RESULT 无法保存、外部进程未确认时保留未知区间，不重新执行。每个完整阶段产物再保留到 Library 后才进入下一阶段。宿主只有独立隔离目录；不改 compiler、安装、线上配置或旧账本。

原 HIA runner 负责一次性子进程、密封 ELF、加载及终止确认；本代码不把隔离有限 runner 称作线上 owner 的执行授权。所有 compiler/helper 文件逐 SHA 核验并禁止读取无绑定 pyc；已有 HEPTA_HIA_ 选择导致拒绝，不清除配置绕过。

## 预算与可解释成本

build 的显式 emit/compile 各一次，compile 内部会原样再导出及再验证，这是库自己的身份检查，不应误计为一个机器指令。build/link 共用 30 秒；父阶段 CPU 30/35 秒、wall 40 秒、outer 45 秒。

native 阶段的独立 runner 10 秒、256 MiB，2,601 次调用；宿主 CPU 10/12 秒、wall 20 秒、outer 25 秒。三个 proof 阶段各 CPU 18/20 秒、wall 22 秒、outer 27 秒，AS 2 GiB。五个 outer 上限相加 151 秒，不包括独立的资料传输等待；没有 20 小时空转。每阶段外层 launcher CPU soft/hard 5/40 秒，使用默认终止 SIGXCPU；较高 hard 仅允许子阶段把其自己的限制降低到上述值，不延长 launcher 的 soft 限。

各层的实际 CPU、waited-child CPU、wall、原生调用+ctypes 时间分别记录。launcher 的 waited CPU 已包含有 wait 回执的后代，不能再与阶段分项相加。纯内核 CPU 不可从 ctypes 纳秒得到，保留 null。极端所有进程硬限之和最多 387 CPU 秒（107 阶段父、10 原生子、两个各35秒 linker、五个各40秒 launcher）；这是保守进程限额总和，并非预计耗时。任一阶段不能完整观察的成本不填零。

这些结果只处理固定终端风险门的数值/机器语义。Belief 精度、First-Passage/Reset、全时域价值最优、端到端模型质量、计算价格和生产采用权限均不从有限匹配或独立模型中的 refinement 推出。
