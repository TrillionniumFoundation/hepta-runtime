# HIA 候选自身可达闭包：恢复源码与 v3 审查候选

**当前发布只保全恢复的源码、输入身份与 guard-only v3 预测字节。尚未确认远端 v3 已形成，也未发起 HIA 编译或 388-call 原生资格。** 实际远端状态必须在原 job/fence 身份对账后单独绑定，不能把本次 Git 保存当作运行结果。

## 组件范围

本 HIA 程序消费冻结 DAG 的拓扑索引、每个状态已经保存的原 Actor 动作、完整合法动作 mask、边动作/后继和概率的 IEEE binary64 位，输出候选自身在正概率边上的可达 bitset。

概率只通过整数位运算判断有限、非负和是否为零，没有浮点规划、浮点归一或梯度。它将反例筛选中的可达闭包环节移入原生 HIA；完整 proximal ridge、信赖域/QP、策略值证明和 NDU 全局优化并未因此成为 HIA 实现。

入口为 `hia_positive_reachability_v1(readbuf graph, mutbuf reachable) -> u32`。完整布局、返回码及有效借用条件见 [ABI_FROZEN_CANDIDATE.json](ABI_FROZEN_CANDIDATE.json)，有界性与证明见 [BOUNDS_AND_CORRECTNESS_ZH.md](BOUNDS_AND_CORRECTNESS_ZH.md)。

## 输入与资格库存

预声明共 388 个原生调用：322 张真实已保存图、9 个正例 fixture、57 个拒绝 fixture。没有新世界、Actor 调用、策略值 DP、质量样本或统计槽位。

真实图来自已曝光 161 世界 × 2 law，原候选为 `932b1783…eac2`。数据整理只读冻结 JSON、原动作数组和已保存可达集合；独立 Boolean 遍历使用原边支持集。每条 raw JSON binary64 数值被无损重建成 F64 位，并与精确 Fraction/行归一 Fraction 的正支持逐边绑定。这里没有声称原归档曾存放二进制概率词。全部私有输入由 REAL_INPUTS_FROZEN.json 的 SHA `782438bca7aed16b4f4a3f64ba881a015d5145e7aa16251a78a6488e4cbcf223` 约束，详见 [PRIVATE_INPUT_BINDING.json](PRIVATE_INPUT_BINDING.json)。

66 个 fixture 覆盖 N=4096、E=16384 上界、非零 root、尾部 padding、terminal、重复边、合法 mask、无关/不可达坏边、±0、正 subnormal、NaN/Inf、负质量以及五项 ABI 拒绝。源码和 [FIXTURES_FROZEN.json](FIXTURES_FROZEN.json) 已恢复为原 SHA，未为新结果修改边界或案例。

## 验证与写出顺序

在读取后续字段前先核 header 与 N/E 上界，再做 extent/offset 算术。完整验证全部 nodes 后才读取 edges 的 child tick；全部图验证通过后才访问输出。每个 selected action 必须属于该节点 legal mask；包括未选择或不可达部分在内的合法 continuation 行、边索引、严格向后拓扑、tick、排序和重复项都受检查。

通过后清零输出、标记 root，按拓扑顺序只传播已达状态的 selected action 正概率边。terminal 0/4/5 不沿 continuation 边传播；±0 不产生可达边，padding 保持零。算法 O(N+E)，不分配、不递归。原子拒绝的输出不写承诺限于有效可访问、无别名的同步借用，且输入借用期间无外部并发修改；不覆盖野指针、异步 kill 或调用方违反 ABI 的情况。

## 固定编译闭包与资源

编译器为 Hepta `0ff780faf809fc111aaa89a6531c34a2171e429a`，52 个唯一文件由 [COMPILER_SOURCE_CLOSURE.json](COMPILER_SOURCE_CLOSURE.json) 及协议逐 SHA 绑定。资格清除相关 selected-owner 环境选择，要求原 implementation identity；没有 Rust 算法代理或 Python 代执行图遍历。

计划限制为一 CPU affinity、每进程 CPU 60 秒、每进程 address space 512 MiB、ld 调用 30 秒、外层 wall 90 秒加 2 秒终止宽限。CPU 60 秒不是进程组总预算；native 上限为 400，固定库存只调用 388 次，不自动重试。

## 唯一 v3 机械变化与未知历史

本地预测只把 `parent_death_guard=True` 加入已有 compile_program_machine 调用。它选择固定编译器已经存在的 linker 生命周期选项；没有改 HIA 算法或输入。预测 wrapper SHA 为 `9656fc3608135c1a5a00e1a87f764055c50d9d5a5f89d1622d5250c28d1b2146`，预测协议 SHA 为 `a6dc38686818942063052474cd5f0cba3032e2226390f803342671c18a98eb4e`。这些预测均由已成功读取的 v2 字节重建。

原 guard-binding job `1a287367f98-774e-4257` 的 launch 状态未知；正式 fence 管理调用返回了传输超时，尚无成功回执。本次公开保全不重写其历史。后续只能在原身份管理对账和实际文件核对成立后推进；不能新 key 重放未知工作。详情见 [REVIEW_ONLY_STATUS.json](REVIEW_ONLY_STATUS.json)。

实际 native 编译和调用都尚未开始。动态 ABI/guard/结果/时限只在唯一资格取得原始回执后才能报告通过；本次静态恢复与源码审查不替代运行验证，更不提供模型准入或生产部署结论。
