# Closed59 v3：固定等式构造次序

v2 的 18 条无条件引理已全部 UNSAT，但四个 whole-word comparison 的首个实例在 `.eq` 守卫处失败，完整正例与负控没有执行。该失败及实际成本、完整已证查询、四个改写步骤都按原字节存证。

实际旧模板把 `Extract(...) == BitVecVal(0,29)` 构造成常量在左；原 SMT 的等式是 extract 在左。固定 Python 绑定中 `BitVecNumRef` 继承 `BitVecRef`，反射比较优先派发数值右项的方法，`ExprRef.__eq__` 则保持收到的 self/other 次序。两处 modular 目标也受 `smin == constant`、`smax == constant` 影响。附绑定源的逐字方法、强制同 sort 时的 coerce 路径和继承声明。

新增 `ordered_eq` 显式调用同一固定 `ExprRef.__eq__(left,right)`，并要求输出确为两个参数的 EQ，且 arg0/arg1 分别与输入 `.eq` 相同。它只在 high_zero 和两个 modular 目标的构造位置使用。它没有执行数学改写、引入假设、调整常量宽度或把语义相等代替 AST 相同。

全部 18 个原命题以新构造的精确模板重新进行原预算的无条件检查；v2 的 UNSAT 不作为新模板的直接授权。所有现存 `require_instance`、typed substitution、原 AST occurrence、规则实例 `.eq` 及 whole-word abstraction 双向恢复检查保留。仍为 18 个 lemma + 1 个完整正例 + 2 个原负控，共 21 checks，原 23 总上限和全部 CPU/wall/文件/内存门不变。不得因结构不匹配跳过检查或临时扩充引理菜单。

原查询、Core/object/ELF、固定 solver、载入身份修复、ABI 三断言和失败即停止规则不变。新请求独立标为 v3；准备阶段只有文件/AST/hash 检查，未导入 Z3 或运行任何证明/模型/native。需要独立源码审阅后唯一执行。
