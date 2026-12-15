# CB-only 分支之前的一次原 A 输入捕获

## 这次唯一增加的工作

本协议对已暴露的 32 个固定 development 世界、15,066 个保留状态，各调用一次原 A 的 NumPy Actor。保存原模型实际使用的 85 维输入，顺序严格是 public43、mass33、bank9。它是一个新捕获实验，尚未执行；旧 H49 捕获和 BANK7 两臂的结果均保持原身份。

原 BANK7 产物只保留 bank9 以及每世界 mass→bank 合并摘要，不能从这些证据恢复 mass33 或 x85。旧 H48 同样不能逆推出唯一输入。这里不作这种反演，也不重复生成世界、图、teacher 或原有科学结果。

已核对原 CB 分支提案的三个 immutable 原件。此前口述的 90033f…/33,700 B 包尚没有可读取的完整 blob 身份；本包是显式的新 capture 源版本，不冒称已复用了那个未定位的包。原 Actor loader 与 profile 函数、原合法观察/动作验证函数复用已经发布并实际使用的源。

## 原前向不增加第二次 represent

原 predict 的程序为：

    mass, bank, pub = self.represent(public, state)
    out = W2 @ tanh(W1 @ concat(pub, mass, bank) + b1) + b2

捕获器只给该实例的 represent 加一个记录包装器。包装器调用原 bound method 一次，检查三数组为有限、原生 binary64、固定形状，记录它们的 C 顺序原词，再原样返回同一 tuple 和相同数组对象。它不构造替代输入供模型使用，不额外计算隐藏层或头，不插入 zero nuisance 投影。为满足本轮完整 H 词门，另复用旧 H49 捕获已经使用的 actor_tap.py 原字节：只以一个局部 NamedExpr 别名保存原 W2 正在使用的 tanh 结果，再在原返回字段之后附加该 ndarray。删除这两个记录节点，AST 必须精确恢复原程序；没有增加一次 tanh、MatMult 或 represent。

predict 保留原两次矩阵乘法与 bias 加法次序。represent 内部原有物理表传播仍属于这一次完整原前向；不能把“两个头 MatMult”误写成整个模型只有两次矩阵运算。

由于拼接的三个原数组同为一维 binary64，原 concat 只按 public、mass、bank 顺序复制原词。捕获的同序原字节因此直接对应这一次 predict 的 x85。包括 signed zero 在内的词都保留；非有限值拒绝。

## 严格门与证据层次

所有 132 个原输入角色先整件 SHA 验证，再开始首次 predict。角色为 32 INPUTS、32 FORWARD、32 SUMMARY、原 manifest、A gzip，另加 32 个已存在的 H49 文件和其原 RESULTS/OUTPUT_MANIFEST，共 33,402,204 B。INPUTS 中原图字段随原 JSON 被反序列化，但程序不遍历其概率边、求值、重建图或使用 teacher。原 values/risk 文件和旧 target.i64 标签文件不是本任务输入；H49 只用于本次必须通过的逐词门，不作新 reference 头计算或优化。

每状态比较原 A 的六个 score 词、belief 词、logit 词和 first-index 合法 action，误差容忍为零。原 mask 与状态键也按照原公开源验证。捕获到的 mass/bank 原词与同次 predict 的返回词逐状态比较。和历史记录的 representation 比较则只能使用历史实际保留的“每状态 mass33 后 bank9、逐状态累积”世界级 SHA；协议不把这个摘要说成历史逐行 mass/bank 原数组已经保存。

完整 4,324 个 network 词在每世界结束重新检查；原 A 全份 canonical 内容最后也保持相同。输入 x85 是本次实际 profile 的产物。原 A 输出匹配本身不证明 H 相同，所以本轮额外逐行比较同次 predict 的真实 hidden48 加常数 1 与既有 local H49：总计 738,234 个词、32 个完整文件摘要，零容差。通过才可报告“本次 ROG H 与那次已保留 local H 相同”；不能推断原始新32运行中未保存的 H 或旧 x85 也相同。若该跨 profile H 门失败，即停止，不自改为输出等价门。

实际 numerical profile 对 Python、NumPy core、BLAS image、线程、架构和 affinity 做事前绑定与运行前后复核。不得以新容差掩盖漂移；任一门失败立即保留部分证据，不生成候选或再试。

## 后续结构分支不在本次执行内

未来可复用 x85 以及原 CB 分组，验证复制 W1 并屏蔽 20 nuisance 列后的输入一致性。列为：

    1,3,4,5,6,9,10,11,14,15,18,19,22,23,26,27,30,31,34,35

本次仅将它们作为布局元数据登记，没有修改输入、权重、路由或计算分支。未来 Belief 分支需要独立冻结与完整实际评价；固定 H rank48 只排除原固定表示上的精确非恒定 affine invariant head，不能代替新分支的正确性或收益证明。

## 成本和留存

最多 15,066 predict 与 15,066 原 represent；同次原 tanh 的 15,066 个结果仅被引用和比较，独立隐藏计算为零。保存 1,280,610 个 binary64 词，共 10,244,880 B；分 32 个私有 row-major 文件。每世界只在原门全部通过后标记完整。中断世界的已记录前缀写为 PARTIAL，最后上下文私有保存，不与完整捕获混同。

1 CPU、512 MiB AS、45 CPU 秒、40 秒科学验收、55 秒 alarm；原单 child owner 56 秒等待、2 秒 kill/reap，60 秒外层上限，输出文件上限 16 MiB、总额 24 MiB、磁盘准入 256 MiB。owner/create-only claim 和部分证据保留不允许失败后新 key 重跑。

本包只准备 Python 研究源码；未修改 Runtime Rust、没有本地 Rust 构建或宣称通过 AGENTS 所列 ssh-dev/完整 CI 门。没有新 forward、训练、seed、DP、solver、projection 或资格执行；executor offline 时未把源阅读当成 Python AST 运行。
