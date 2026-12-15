# 原 A 第二 MatMult 的真实 t4 捕获

这是独立的新一次捕获计划，尚未执行。固定原 CB85 capture 的132角色/33,402,204字节、同ROG Python3.12.16/NumPy2.3.5完整数值绑定、全部15,066状态、原H49词和原返回词门。没有新候选、图、价值/风险DP、训练、seed或fresh输入。

原 actor_tap.py 的 hidden tap 全部保留；新增只在原第二个 MatMult 的返回 ndarray 外包一个 NamedExpr，并在原五个返回字段及旧hidden字段之后附加prebias字段。删除这两个新节点，必须机械恢复原hidden-tap AST；旧tap本身再恢复原Actor。两个 MatMult 与原b2加法的节点、操作数和顺序不变，没有 q−b 或精确点积重算。新的报告保留 old_hidden_tap_report 并与原H捕获报告逐对象相等。

每状态仍只有一次原predict/represent，且原representation wrapper返回原tuple/数组。保留原X85捕获与所有旧门，另写32个private/{world}.T4.f64，共60,264词/482,112字节。四行全部保留，包括固定Belief行；dtype、shape、有限性及顺序均检查。原全parent内容/4324network词不变。当前失败行的原t4 raw hex放进LAST_WORD_GATE_CONTEXT；之前已通过行另写partial，不能作为完整缓存。

新代码只改actor_tap.py/run_capture.py及owner任务schema/status；limits.py只新增t4常量，45CPU/40science/55alarm/56wait+2reap/60outer、单核512MiB、单文件16MiB/总24MiB均保持。INPUT_PINS/ROLE_PATHS/RUNTIME_BINDING/ACTOR_SOURCE_PINS及七个其余Python帮助模块逐字复用。旧CB85全部原件不改。

输入文件实际位置与权限只在未来owner读取时确认；本次没有H探测。root可按STAGING_SPEC以create-only方式落新source/control，再核完整seal/request后唯一派发，UNKNOWN只观察原身份。

这是必要的直接t4证据，仍不等于全bias box NumPy Actor不变性证明。保留临时ndarray可能影响后续分配，因此严格要求全部原父本H49/输出词门，差异失败时不改score anchor。捕获完成以后可选择明确的缓存前缀RNE模型；若要宣称普通完整Actor全域上界，还需独立执行合同或严格误差外包。
