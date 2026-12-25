# 完整参数银行的七步原生执行合同 v2

这是执行环境重建后的新版本。旧 v1 的 5960 次计划任务和未完成批次 admission 保持 UNKNOWN；本包不重放旧请求，不把中间日志当完整回执。

HIA 接收 8 个互不重叠、调用期间不变的外部范围：完整 plan、按序的四块物理 binary64 参数、输入状态、输出状态、输出轨迹。每个范围仍不超过 65536 B，正式 VM 保持 10000000 ticks 和 16 MiB heap。所有参数先在 HIA 内解码校验一次，之后最多执行 7 次状态迁移。HIA 自己选择节点、action、edge、权重偏移、矩阵乘法、未归一化 belief 传播和 max/tie；宿主不预计算分数或选择下一节点。

物理 binary64 参数是 scaled_integer/2^48，绝非把整数本身当系数。每个原始整数端点逐词验证 encode/decode 和独立 Fraction(binary64) 相等。数据以完整参数流及 ordered chunks 的 SHA 绑定；不接受遗漏、重复、乱序或混代块。内核只核结构和身份字，不自行算 SHA；完整内容哈希、generation 和读期间不可变性属于隔离 owner/Runtime 的持久 IO 边界。

内部固定 owned heap 为 262144 B 解码银行、8768 B 状态及 61632 B 轨迹，合计 332544 B。新 profile 明确增加内部缓存，没有增加既有 VM heap 限额。外部写只在整批所有校验和迁移成功后发生；正常错误返回保持两份外部输出原样，高 16 位为已完成内部前缀数，低 16 位为拒绝码。硬崩溃、trap、丢回复属于 UNKNOWN；双 buffer 写不是硬件事务，不能自动重试。隔离 owner 只消费确认完成且完整来源再次核验的响应。

终止动作 0/4/5 的向量已包含当前调用成本 c；continuation 使用 -c sum(q)+sum_y max V_child(q T times emission)，不再减一次终止费，不做 Bayes 除法或 rho/A。root q 包住归一化 belief，child q 是非归一化质量区间。深度 d 的总宽 W_d<=33+2280d；预测宽 <=W_d+2212，观测额外 <=68。宽度与质量均受输入校验，最大深度 6。原 first-index strict-greater tie 通过外向区间认证；无法分离返回 255/abstain，不凭 hash 相同或重叠区间宣称数值相等。

复用已发表 Q48 二进制解码和 24-bit limb 乘法，函数体不变。系数绝对值 <=24Q，质量 <=Q+15925；高低拆分 cross<25*2^48、tail<2^49，状态值限制在 [-32Q,2Q]。三个原根 tick 分别 0/1/2；只允许原 mask 51/55/59 和 tick6 的 49。完整树回溯、成本和终点值必须由独立 Fraction 区间参考逐状态比较。

`bound.py` 在通过 Core verifier 的图上检查每条回边有显式循环界、自然循环嵌套且去回边后为 DAG。它将分支成本全部相加，callee 入口/操作/终结 tick 全计入，给保守上界。循环数值界来自冻结源码 guard 与常数，不是任意程序终止证明。超过 10M 就拒绝构建，不能提高预算。

本次 build 阶段仅生成源码/Core/机器码，计划 native=0、模型=0、Bayes DP=0。后续 synthetic、正式 admission、12 个固定原输入分别冻结并持久保存 intent、成本、结果。原始参数和私有逐状态证据不推公开 Git；源码、来源 hash、合计和失败回执可发表。模型质量与生产采用另受独立门控制。
