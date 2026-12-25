# Closed59 组合证明：v2 执行前身份读取修订

v1 已终止于 Python 属性读取：固定 Z3 绑定的初始化末尾执行了 `del _lib`。其 0 次 solver check 和实际 CPU/wall 成本原样保留，新请求没有重用 v1 的身份。

本修订逐字抽取固定 62649 的 `SafeCoreRejected`、`require`、`_solver_identity` 三个定义，附原文件全体字节及哈希。执行时从 `Z3_get_version` 默认参数中保留的实际 ctypes 函数追到唯一 CDLL，读取其真实路径和库字节；同时计算已加载 Python 绑定的文件哈希。完整 observed identity 必须等于原协议，记录实际观察值。没有导入或更改共享 compiler。

原 39 件冻结材料中，只有 run.py 的上述身份读取、run_once.py 的独立 request_id，以及两份协议的 request_id 改变。全部 18 个引理、21 个预定检查、原三份完整查询及 ABI 前提、原 Core/object/ELF、11 个固定 Z3 文件和所有预算保持相同。v1→v2 的精确文本 diff 随包提供。原 prepare.py 保留作来源，v2 只运行 prepare_v2.py 做文件/AST/hash 准备。

准备阶段不导入 Z3、不启动 solver、compiler、原生代码或模型。新身份仍须源码审阅后唯一派发；任何 UNKNOWN、缺失 AST、身份不匹配或资源失败均停止，不利用剩余槽改变命题或重试。
