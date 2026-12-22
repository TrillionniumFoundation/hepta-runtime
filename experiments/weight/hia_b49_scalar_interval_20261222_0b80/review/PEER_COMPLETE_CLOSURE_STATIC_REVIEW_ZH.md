# B49 整数区间核：完整封套独立静态审阅

## 结论与本次范围

对 `REVIEW_INDEX.json`（7,268 B，`f98ee56606b2c3c793c7ac2db8ae7c138ab1a56f5099fb978328003c527d393b`）所列最终源码、ABI、输入准备协议及 native 草案完成独立静读，**未发现新的执行前源码阻断**。原核心 `.hia` 未变，失败部分计数的两源修订正确。本结论承接同目录已保存的数学证明、编译器 cast/borrow 审阅与核心源码审阅；不把静态结论写成已运行、全后端精化证明或授权。

本次只读取源码、声明式协议与审阅 metadata，独立核对 26 个列明文件的完整长度/SHA，并从保留旧稿重建完整 8,186 B 差分，逐字相等。没有打开 177 个 case 报告、实际 Q/H/world/动作数组，没有导入目标模块、生成或求值夹具、调用参考、BFS、编译器、native、模型、LP、DP、PMF，也没有查询新的 H 状态。完整身份及零调用范围在 [HIA_COMPLETE_CLOSURE_REVIEW_INPUT_PINS.json](sandbox:/workspace/scratch/0b80cd98f64f/b49_interval_word_order_spec_v1/HIA_COMPLETE_CLOSURE_REVIEW_INPUT_PINS.json)。

## 1. 整数内核与 ABI

已审实际 `scalar_interval.hia` 为 22,888 B，SHA `3a82c8a7361e58b6e8d6386e015c2a9081be5b2bfde02c99ba2a02abadb3754f`。有限 binary64 字的序键、同宽 wrap cast 和有符号比较与固定编译器实现一致：两种零仅在比较与输出端点时归一；负数键是原字 XOR 去符号掩码，再解释为 i64。XOR 符号位给出精确相反数。原分组键的字节不归一。

内核第一遍核完整头、精确 extent、全部行的 mask/teacher/四个 Q 有限性及 Q0 的零幅值；所有行通过后才进入写输出的第二遍。非法动作槽的非有限 Q 也拒绝，不转换成数学空集。teacher 与更早合法索引的比较严格，与更晚索引允许相等。固定分数失败返回 reason 1，`+0/+0`、两端闭且 empty；仅界冲突的 reason 2 保留最终有限界与开闭标记。`c=0` 的合法闭单点不被误判为空，严格端点也不改写为 nextafter。

借用接口的源级 extent、空指针、地址加法和涉及 mutbuf 的重叠拒绝，与调用器使用两份独立存活 mmap、输入页只读、整页 canary 的路径一致。调用器观察完整 64 位返回寄存器，要求 Core 成功/拒绝的高 32 位为零，避免把借用封套拒绝误当 Core 返回。此审阅不声称任意悬空裸地址安全。详见已有 [HIA_KERNEL_STATIC_CORE_REVIEW_ZH.md](sandbox:/workspace/scratch/0b80cd98f64f/b49_interval_word_order_spec_v1/HIA_KERNEL_STATIC_CORE_REVIEW_ZH.md) 与 [COMPILER_CAST_AND_BORROW_REVIEW_ZH.md](sandbox:/workspace/scratch/0b80cd98f64f/b49_interval_word_order_spec_v1/COMPILER_CAST_AND_BORROW_REVIEW_ZH.md)。

## 2. 原保存事件到新输入的绑定

`bind_saved_event.py`（4,736 B，`4529a1c633ef324aa340d5cc8b7734da0292dae53b65d9c9827835e0b7549f57`）在 `prepare` 进入任何 case 解码之前执行。它核唯一原 H `1a29e500b3e-d253-b2d2` 的 durable exit 0、完整同步且未截断的双日志、terminal 与 RESULT 的逐 pin 绑定、原协议 SHA，以及 manifest 对 RESULT、aggregate、177 个有序报告的完整成员关系。聚合须明确为 `filtered_direct_belief49`、177 世界、76,984 原轴状态和 1,236 支持行。它没有重新算支持图。

最终 `prepare_inputs.py`（9,032 B，`617af093ac35d6617cff0785aba8520f21a6265957cc6e2fa6654a2d69a95747`）逐 case 核 ordinal/case_id/split/states/output_name；逐行核已保存支持序、teacher、合法 mask、四个 canonical finite float.hex 字及其 32 字节 SHA。它从保存 Fraction 字符串恢复 expected 端点，先限制词法/长度，再限制分子分母位数并要求精确可表示；不重新求解实际区间。原 reason/empty/open flags 和所有空行均保留。1,236 行及每世界支持行上限的检查与源协议相符。

实际准备读取列表是 177 份原报告、声明合计 1,049,568 B；本审阅只检查该 metadata 列表，没有为核此总数读取报告。36 个合成 expected 另由通用仿射不等式 Fraction 参考产生，不能把实际 expected 的解码称为新的独立 oracle。保存轴仅来自旧开发集，不是新世界或泛化测试。

## 3. 失败计数修订

已独立重建并核对 `PARTIAL_COUNTERS_SOURCE_DIFF.txt`，SHA `366621e7c8d12ad0cc1e305347bba391378f2f0c8af8322cdcbd7b97668aad7e`。变化只包含两源的共享计数路径与说明。

runner 在调用 helper 前建立并挂入 RESULT 的同一 `work` 字典。原事件绑定、夹具构造、合成参考分别有意图/返回；报告读取与 JSON 解析分开记录；expected 解码返回在后续拼行/写盘之前计入。异常返回到 runner 时已发生计数仍在 RESULT 中。成功时 helper 返回的 counters 仍是该同一字典。这里 `synthetic_reference_calls` 明确是成功返回数，意图数另列，不代表所有 Fraction 基础运算数。旧稿保留，算法、输入、36＋1 调用轴与预算未改变。

最终 driver 为 10,753 B，SHA `7da71984fb14950184425adee2eb7064080e6e09011fe52dc47e0f238d713433`。它在调用 helper、最终 tick 失败时将 passed 置 false；普通异常尽可能保留部分 RESULT。启动/bootstrap/目录或严重资源失败仍可能只有外层日志，SIGKILL/主机失联也不能保证完整尾部，这不能据部分 passed 字段补成成功。

## 4. I/O、权限与预算路径

`prep_closed_io.py` 对固定 pin 作 NOFOLLOW、单链接 regular、精确长度、前后 fd/path 身份与 SHA 核对。输出只允许预扣账的单个 O_EXCL 路径，逐件 fsync、完整回读；额外网络、子进程、ctypes 与目录扫描均被该准备事件的 audit hook 拒绝。Python audit 是当前 Python 调用约束，不是通用原生隔离证明。

输入准备协议最终 SHA `7a52fb948c828736d79b0aa2a853fd7066270d2beb5cec03382aaaeaab9d8a1a`，仍为未授权 DRAFT。15/18 CPU、28 秒 alarm、30 秒 H、512 MiB、active 13 CPU/25 wall 的终末余量与源码一致。读回 16 MiB、metadata 2 MiB、source 256 KiB、报告 8 MiB、单文件 1 MiB；输出 4 MiB包括 claim 与 64 KiB 日志预留。最终 terminal 自身长度纳入账，并在全部工件 fsync 和 stdout flush 后再核资源；alarm 直到该检查之后才取消。H 终态仍是整事件资格的独立必要条件。

native 草案 SHA `4fa376aa7653d8a4b60079ef51bd8e5f13771f3aeda2670276f69015254eb27b`。四个 runner、52 个固定 compiler 来源、linker 字节、36 合成加 1 个完整实际轴、一次加载和 37 次调用均在源码有固定门。`saved_expected_intervals_recomputed_by_host=false` 的修订准确：native 会实算区间，host 不重算实际 expected。

native 的 16 MiB 账只涵盖 `native_once` 与 linker 逻辑预留；外层 claim 至多 1 KiB另列，H 日志单独保留。每进程 CPU soft/hard 50/55 与已退出子进程加自身 CPU ≤50 的完成验收不同；后者不是运行中硬聚合 CPU 限。子进程 ru_maxrss 也不是同时峰值之和。64 MiB 读账限 harness pin/readback，不覆盖 compiler 与系统 loader 内部读取。这些边界已在最终源码与 ABI 说明对齐。

## 5. 后续仍需实际绑定的项目

本次没有产生可执行授权。输入准备仍须以原唯一 key 正式冻结；随后保存真实原 H 完整终态、日志、结果及全部准备文件 pins。native 草案的 prepared_pins、preparation_result、cases、准备协议 SHA 和明确加载权限仍为空/false；这些须据该次真实准备结果机械填写，并经 ROOT 审阅，而不能用本静态 note 或旧成功事件代替。

即使之后 37 调用全部通过，最多是这个隔离 v9 内核在固定输入上的完整字节语义一致。非空实数区间不证明有可表示 F64 点，更不证明一组共享 49 维权重可实现 1,236 个要求；本核不计算风险门、收益、成本或生产 NDU，也不修改原十源预检。
