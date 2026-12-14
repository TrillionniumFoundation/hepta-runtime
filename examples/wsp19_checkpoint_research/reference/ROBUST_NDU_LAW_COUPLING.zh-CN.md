# 固定 law 的全局控制：两个精确反例

本页给出两个合成的结构反例，用来约束后续 NDU 控制器设计；不读取 Hepta checkpoint，不代表真实模型质量实验。所有有理数均由 [JavaScript 精确整数程序](robust_law_counterexamples.mjs) 校验，[执行结果](ROBUST_LAW_COUNTEREXAMPLES.json) 保留输入结构、值与对偶见证。

## 点态 minimax 不等于固定 law 的全局 minimax

两个状态各以 1/2 概率出现。law A/B 在整次决策前已固定，但策略不知道是哪一个；策略观察状态。两个 submit 的收益互为相反数，STOP 为零。

| 状态 | law | submit0 | submit1 |
|---|---|---:|---:|
| s1 | A | −1/2 | +1/2 |
| s1 | B | +1/20 | −1/20 |
| s2 | A | +1/20 | −1/20 |
| s2 | B | −1/2 | +1/2 |

逐态最小化两law最坏regret得到两个状态都以10/11概率选择submit1。每个law的平均regret均为1/11，期望收益81/440。若两个状态都确定选择submit1，每个law的平均regret只有1/20，期望收益9/40。全信息逐态oracle在每个law的平均收益为11/40。

后者确实全局最优：给两law各1/2对偶权重，每个状态上STOP/submit0/submit1的加权regret分别为11/40、1/2、1/20。任意状态依赖随机策略的该加权平均regret至少1/20，因而两law最坏平均regret至少1/20；共同的全submit1策略在两个law上均达到1/20。这个证书覆盖全部三动作随机策略，无需数值优化器。

因此，把 WSP34 的逐态 minimax 公式直接装进Belief或动作层，并不能据此宣称获得固定law的最优全局控制。本例甚至没有动态可达性问题；加入受策略影响的状态到达概率后，更要显式规定全局目标。

## 逐时最坏 law 会扩大对手能力

另一个两步任务中，继续的奖励在law A下为(+1,−1)，law B下为(−1,+1)。固定law时继续总收益都为0；一开始另有立即拿−1的SAFE动作。因此固定law最优选择继续，稳健值0。

如果每一步单独选最坏law，继续被评成−2，控制器改选SAFE得到−1。这不是原固定law问题的最优解，而是允许对手中途更换law后的更保守问题。它可以给原问题下界，不能被称作原问题精确Bellman解。

## 对 Hepta 编辑规划的约束

- 若law固定但未知，考虑从实际可观察历史更新的law posterior或其不确定集合；禁止把不可见真实law索引当作合法输入修复。
- 若实际任务确实允许逐阶段不确定性独立变化，应明确该rectangular合同和费用/风险语义。
- 采用点态必要条件、保守下界、固定law全局优化或真实NDU，必须分别记录目标。局部证书正确不等于所接目标正确。
- 本例没有训练、模型调用或参数安装。它关闭的是一种错误的全局最优推理方式，不是未知环境中的收益缺口。

可重放（支持BigInt的Node）：

```sh
node --input-type=module -e 'import("./robust_law_counterexamples.mjs").then(m => console.log(JSON.stringify(m.verifyLawCoupling(), null, 2)))'
```

本轮在工具JavaScript执行环境运行同一函数体及模块包装后的函数；没有运行上述Node命令。两次均为精确小规模合同核对，未调用任何模型、solver或原生内核。
