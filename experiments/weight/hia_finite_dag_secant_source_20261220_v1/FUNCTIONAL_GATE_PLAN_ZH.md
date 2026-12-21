# 固定32项功能资格（准备，尚未执行）

矩阵在secant_cases.py：18项结构合法，其中11个pair通过、7个数学拒绝；14项preflight拒绝。32名称固定，0运行时选择。return7在绑定范围内不可达，不调用helper或篡改target追求覆盖。

覆盖weak/strict/no roots、残差相消、正割线传播/零割线阻断、反号/零分母、±0、正负min-subnormal、四个maxfinite的2100位forcing、巨大中间项后相消、多弱根、唯一n4096/E16384极限图。拒绝覆盖magic/mode、node/edge nonfinite、n/E越界、截断、expected/output长度、独立header、回边、ordinal、hybrid原字连接、root count。

独立reference用Python大整数直接解码F64字并算forcing、符号和拓扑，不调用HIA/limb/float/NumPy。每case一次reference，另核固定status/pair声明；native全部输出逐字比较。拒绝时整个output哨兵不变；全部case核只读/独立mapping、前后canary、完整u64返回（高32=0）。

拟一次保留compiler闭包构建、32target、32reference；0helper调用/旧门重跑/模型/solver/Actor/DP/RN32。compiler实际emitter次数、host pins、runner/argv待绑定后root准入。当前仅AST和HIA文本发射，不称资格通过。

唯一最大图input917888B/output428304B；其余31项最多3节点2边，input≤736B/output≤2472B。全input+expected+native output+reference output上界1,962,864B。拟8MiB全证据，最终逐件核源/ELF/日志，不依赖压缩；1MiB单buffer cap不提高。

拟CPU30s/wall45s/outer55s、AS1GiB。未测性能不保证限时成功；失败/unknown保留前缀，不自动重放。功能门不授予source/model/NDU/production准入。
