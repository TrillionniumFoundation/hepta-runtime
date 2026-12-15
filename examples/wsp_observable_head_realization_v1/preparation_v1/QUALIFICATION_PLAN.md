# 最小资格与错误路径

状态：静态准备；没有新的数值资格、模型、solver或native执行。

静态准入可独立完成：逐文件SHA、所有新Python AST parse；对三个原vendor文本运行actor_tap.prepare_modules只做AST操作，检查恰好一处原tanh表达式、一个新增别名/返回字段，以及去掉工具化节点后的AST与原选中AST完全相同。此函数不执行原定义、不导入NumPy、不构造Actor。其运行若实际发生，应单独保存真实回执，不能预先写PASS。

原source-only负例可限定为未知vendor SHA、原predict结构改变、重复tap字段三种拒绝。因原SHA已固定，错误必须在Actor construction前拒绝，不需要为这些控制重跑模型。

未来完整capture的实质门已覆盖：有符号零等F64词差异、tie action不同、原状态顺序变化、旧mass-bank哈希不符、H非有限/超tanh域、目标类新增/缺失成员、磁盘/内存/CPU/wall不足。不得用epsilon或重新选方向修补。保存started与returned计数，半途失败不称0输入工作或0已开始forward。

源缺失/源seal或资源准入失败可能在输出目录创建前发生，外层应保留退出状态和stderr；输出目录创建后的异常写REJECTED_OR_UNRESOLVED_NO_CANDIDATE。SIGKILL/磁盘失败可能只留下部分证据；不能承诺无条件完整回执。create-only目录阻止同一输出再次启动，原失败目录不清理。

head_geometry的数学边界用精确纸面反例审阅：相同H但要求WAIT与REPAIR时有Q1>=Q3和Q3>Q1冲突；晚索引tie允许、早索引tie拒绝；solver RHS不得换成最近F64常数；实际delta来自编码词之差。当前未执行这些数值例，不附伪造测试计数。

旧13故障native套件、Rust nextest、Runtime CI和所有旧科学均不重复。本包没有新增这些通过声明。
