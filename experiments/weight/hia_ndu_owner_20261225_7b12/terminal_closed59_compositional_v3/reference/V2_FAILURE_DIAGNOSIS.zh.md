# Closed59 v2：18 条引理通过，实例结构检查停止

## 已完成与未完成

实际已加载 Z3 的 name/version/binding/library 身份完全命中原协议。18 个无条件引理全部 UNSAT；其中两个完整低 35 位投影等式的求解 CPU 分别约 0.000365、0.000377 秒。全部 18 检查 CPU 合计 0.067436428 秒；子进程完整 CPU 0.982085 秒，外层 wall 1.292833670 秒。

已持久化 4 个同余步骤、15 个规则实例。随后 `require_instance` 拒绝结构不匹配。最终完整正例和两个负控均未派发。原完整 mismatch 尚未得到新的 UNSAT；本轮既非最终反例，也非整体证明通过。原 UNKNOWN、v1 的 0-check 失败及此次失败全部保留。

## 首个不匹配的静态定位

最后完成的步骤是 `group_original_upper_machine_condition`。下一步按 Python 求值顺序首先对 core 的 a!13 应用 `word_highlow_LE`。

原查询 a!9 使用 `(= ((_ extract 63 35) Smin) zero29)`，extract 在左。实际已保存 `lemma_word_highlow_LE.smt2` 使用 `(= zero29 ((_ extract 63 35) highlow_word))`，常量在左；代入 Smin 后顺序仍相反。之前的改写没有反转这个 core 的 equality，因此两者 `.eq` 不同。

固定 z3.py 的 `BitVecNumRef(BitVecRef)` 继承关系使 Python 在 `BitVecRef == BitVecNumRef` 时优先派发右操作数的比较方法。该方法 `ExprRef.__eq__` 按收到的 self/other 顺序调用 Z3_mk_eq，不把语义等价误当 AST 相同。两个 modular equality 的 `Smin == constant`、`Smax == constant` 目标也有同类方向，虽各自已经证明语义成立，后续 strict 模板仍需要统一的准确方向。

该定位仅阅读原 SMT、实际保存的 lemma SMT 和固定绑定源；没有重新导入 Z3、执行求解或重放 AST。后继拟用显式调用 `ExprRef.__eq__(left,right)` 的有序构造，并检查输出两个参数分别 `.eq(left/right)`。这不授权未证明改写；18 条新模板仍必须全部重新得到 UNSAT，原实例 `.eq` 守卫保留。

## 范围

原图、模型、权重、新世界、梯度、HIA 和 native 调用为 0。本轮只推进既定终端 gate 的离线机器语义证明，不能据此宣称模型收益或 live admission。
