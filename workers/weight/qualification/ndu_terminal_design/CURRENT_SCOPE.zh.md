# 当前静审结论与使用界限

root目标合同与独立静审均已完成，0新资格执行。后续独立原生组合程序采用root的E=256u=2^-45连续域界；ROUNDING_BOUND.zh.md保留另一个较松的独立推导。两个界都以同一9add+4mul、RNE、渐进下溢、逐操作舍入和固定输入域为前提。

INTERFACE_DESIGN.zh.md仍是未实现的设计草案；其输出限于A/rho/三个终端相对值及终端argmax。未归一化终端值不能直接与任意旧continuation分数混用。当前没有decoder替换、权重编辑、模型评价、native新调用或质量改善。
