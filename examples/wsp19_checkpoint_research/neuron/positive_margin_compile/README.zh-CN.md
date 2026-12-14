# 给全部可编辑 Q 比较留下正间隔

这是针对已发生的数值问题而作的一项冻结修订。原 minimum-L∞ LP 虽报告可行，但在两个弱等分状态的原始完整前向中改变了动作；原 minimum-Frobenius QP 虽通过，却仍允许部分可编辑比较贴着零间隔。为降低这种脆弱性，本阶段保留同一 A、同一 1,004 个旧 development 状态、同一 guarded target、同一 147Q 支持及同一 Frobenius cap，将原来的 **777 条弱比较全部加强为 `2^-24` 正间隔**。原 723 条严格比较不变，1,284 条不可编辑 terminal 比较仍按原 tie 规则检查。

协议 SHA-256：`8959cbce43b1456c053ba919e82be57dcd01dde6effb89486c9f354f56fb04c1`。原四臂 Kaggle 协议和候选保持不变。编辑者在新 32-schedule 质量结果被屏蔽的条件下冻结并封存本候选；随后确认前两次云端运行均在新 schedule 生成前失败，没有可供本修改使用的新测试数据。

## 结果

| 项目 | 实际结果 |
| --- | --- |
| 声明的所有可编辑比较间隔 | `2^-24 = 5.960464477539063e-8` |
| 实际完整 forward 最小可编辑间隔 | **`5.960464422027911e-8`** |
| 预声明实际验收门槛 | `2^-25 = 2.9802322387695312e-8` |
| 实际修改词 | **98**，WAIT/READ 各 49 |
| ΔF | **.07881015826199085** |
| 原弱比较 QP 的 ΔF | .07880990105598733 |
| 1,004 状态目标动作错误 | **0** |
| 原四组完整 policy-value hash | **全部保持** |
| QP 数值约束最大残差 | `3.8164e-16` |
| 全编译与检查 CPU / wall | 2.8664 / 2.8500 秒 |

新完整 canonical checkpoint SHA-256：

`56ce773e13bfa97e8a35266dacb1b222b24380195967adaa8b89e839274f4ad2`

求解目标仍为预声明的最小 Frobenius QP，以 minimum-L∞ LP 可行解为起点。两者均完整保留在结果中；没有按新场景效能选择 solver、margin、半径或参数支持。这里的“最小”是数值求解目标，不是对离散浮点参数空间的形式最优证明。真正验收依据仍是序列化后的原始完整前向、实际参数 cap 和动作/价值保持。

## 原生写入与逆向恢复

`native_check.py` 已实际调用现有、源与 image hash 固定的 HIA binary64 patch 内核。它根据原生输出重构完整 checkpoint，得到上面的精确 SHA；同一 primitive 再执行 inverse，全部 **196 words / 1,568 bytes** 恢复。第三个 Q 通道和 Belief 各 49 words 仍原样，其他模型字段及两个源文件不变。新增两次成功 native 调用，详情见 `NATIVE_CHECK.json`。

这一联通没有重新估计模型效能，也没有把完整模型 forward 或 QP solver 迁入 HIA。它证明原生参数编辑能产生已封存的确切候选，并精确逆向恢复。

## 为什么不能把它称为泛化改善

新旧 QP 在旧 1,004 状态上执行相同动作，故旧 utility 也完全相同。新增间隔解决的是已观察到的零间隔风险；没有新任务收益。它也未证明任意 CPU、F32 lowering 或任意输入都保持动作。跨平台执行还需实际资格验证，未知输入还需独立评估。

后续云端若用 exact-bit sparse programs 运输已封存候选，应另立明确协议，记录原重建失败，保留原四臂，并把本候选作为单独的新臂。不能将新候选悄悄替换旧候选，或把环境差异造成的重建失败写成原实验已经完成。

## 重放

本阶段使用与前阶段相同的同级目录布局，运行 `python -B run_compile.py`。所有输出 create-only；重放须用新的研究目录树。源码、原 A、source hashes 和旧 certificates 均需一致。原生检查另运行：

```bash
python -B native_check.py --native-dir /absolute/path/to/examples/wsp18_native_word_patch
```

须先按该模块说明构建并资格验证 `target/r1/word_patch.so`。完整模型数组保留在任务专属 `private/`，公共包只收录代码、协议、结果及身份；另行冻结的 portable sparse program 会明确说明其模型参数来源。
