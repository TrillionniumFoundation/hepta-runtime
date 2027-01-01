# Pocket scorer3 A 的原生字节事务接线：范围与正确性

## 1. 实际限制和复用选择

本扩展使用 Runtime 已有 v9 函数 wsp_f32_page_stage_v1，原核和原 wire pack 均保持原字。f32_page.py 的 PAGE_WORDS=1024、MAX_WORDS=1048576、MAX_EDITS=8192；原 kernel 单页要求 1≤count≤1024、changes≤count。实际 A 是 1×768 的 F32，共 3072B，所以完整编辑集合只需要一个现有页面。旧 field96 的 384B 三处常量是该接口的固定域，不是 ISA 上限；C1 的 ≤8 changed words 只属于 12-word 条件矩特化，不能用于限制本任务或冒充任意矩阵预算。

一条页面输入是 64B header + 8nB current/expected + 16kB edits。n=768、k≤768，最大 18496B；输出 3072B。每个三元组是 (u64 index,u32 exact_old,u32 exact_new)，排序且唯一。新源码不调用 scalar fallback，也不让 Python reference 代替 HIA。

## 2. 因子和 parent 不是同一对象

旧 PagedF32Owner.initialize 对 nested_factor 要求 parent_effective_anchor_sha256 等于当前 artifact SHA。该旧域拥有的是有效矩阵。在实际 Pocket 中当前 artifact 是 child A，而 parent anchor 是原 parent 的有效矩阵，二者不能伪设相同。

新增 Scorer3AOwner 使用明确 factor-binding.v1，并保持 inference_representation="nested_factor"。它单独核 child A、完整 child adapter、固定 B、其余五因子、原始 base/bias、原 parent adapter、三层完整有效矩阵、原 snapshot manifest。只有初始化身份判断被明确扩展；原 SQLite 三表、BEGIN IMMEDIATE、generation/epoch、reservation、stage/decision/native lease、未知状态和原 _finish CAS 都继承不变。不通过临时假锚调用旧初始化后再改行。

两份候选已在本模块设计前保存：DIRECT_RIDGE 02c7c02a…d86，BP_FIXED_BRIER 9b2b4be0…ceb。初始 child 为 94a8a227…ee0。完整 SHA 均固化在源码。每份容器 9988B。原 Adapter.parse 仍要求 F32 有限、唯一 header key、无数据孔洞/重叠和完整 tensor 范围。所有六因子名称、header 字节、各 shape/offset 都相同；只有 A 的真实 32-bit words 可变。B 必须有限且连同符号零规则严格非零，其余五因子原字不变。

## 3. 原生 stage 与精确逆向

原核逐项检查 header、count、length、当前/期望 words、有限数、排序 index 和 expected old。任何拒绝都发生在输出 copy 前；原 owner 还检查拒绝输出仍为 0xa5。成功后原 owner 逐字核完整页面输出，不能逃逸冻结 edit set。

stage 保存真实 native A artifact；容器封装仅复制原 header/未改字节并替换 A span，验证整个新容器与已保存 selected adapter 原字相同。没有重新计算浮点参数，也没有重新选候选。

逆向使用 (index,new,old)，继续调用同一页核。旧 owner 对整页恢复字节进行比较，完整 restored artifact 被保留。封装器再要求全部 9988B 等于原始 child。不存在减法恢复、再量化或忽略 -0。Python 在这里负责不可变容器封装，不宣称 HIA 直接写了在线 Torch 参数指针。

每候选实际成功路径为 2 次参数页调用、3 次 wsp_transition（stage、拒绝、post-COMMIT terminal），共 5 次；两候选合计 10 次。新 TransitionOnlyControl 复用原 LeasedNativeControl._call 的真实 retained-lease 校验，只移除未使用的接受权限，acceptance 永远拒绝；不伪造旧二 lease 适配器的实例或资格。

## 4. 原预算数学保持原浮点实现

原 norm_report 对三层依次计算：

reference = parent_effective[layer].double()
delta = adapter.full_effective_weight().double() - reference
n = float(delta.square().sum().detach())
d = float(reference.square().sum())

每层 sqrt(n/d)≤0.005，按原字典次序累积 num/den 后 global sqrt(num/den)≤0.0025。所有 d>0。full_effective_weight 先按原 F32 B@A 与 index_add 形成有效矩阵，再转 F64；不把理想 base+B*A、A 因子范数或重设 child 基线当成该 gate。

预算接收器使用原始完整 parent 快照、真实 frozen base rows/bias、原 child 六因子，按原三个 layer 次序构造普通 CPU F32 tensors。原 RowLoRALinear.full_effective_weight 和 MaskedActionLinear.full_effective_weight 原函数通过 MethodType 绑定到最小接收器；TradingDecisionCell.norm_report 原函数在相同字段上执行。两方法分别只读取 base.weight、row_index/col_index、B、A，源已逐行核实。其余 scorer.1 base 行必须原字等于完整 parent，原 denominator 没有零填充。

此最小接收器不是 whole model、不是 original forward 替代品。无需 nn.Linear/LoRA 构造器，因此不产生新的初始化 RNG。它只能证明实际保存参数通过原预算。各次 probe 将 native A 字节装入私有 CPU tensor，核实际字节，再调用原 norm；finally 恢复原 child A，包括符号零，检查同指针、全部因子、base/bias 和 parent anchors。该预算仍由 PyTorch 原方法计算；未宣称原生 HIA 预算内核完成。

## 5. 负向采用政策和未知边界

第一轮是 native-byte qualification，明确 always restore。原 owner 的 quality_rejected_rolled_back 在此表示冻结的无采用政策，不表示已经观察到新的 Brier/收益退化。AlwaysRestoreIssuer 只能返回 VerifiedRejection；新 owner 拒绝 VerifiedQuality，原生 acceptance 能力缺省禁止。即便预算成功也没有生产采用。

known body/budget failure 可以在同一已完成 stage、同一原 owner、剩余期限允许时走原逆向。进程/调用终态 UNKNOWN 时保留原 reservation 和实际 lease；不重派、不用不同 key 退休旧调用，不把宿主死亡当作内存恢复。原 active parent artifact 在 private stage 期间本来就不变。反向成功与完整物理执行结束必须有独立终态证据。

## 6. 后续实际执行的必要资格

现交付仅源码：未 parse、未生成 Core、未编译、未 load、未调用 native、未读取实际因子 payload 或新样本。根需绑定原已资格 v9 page 和 transition 的真实 retained artifacts/leases 与兼容环境。源码存在不等于 installed catalog 支持实际执行；旧 x230 v9 UNKNOWN 也不能用作新资格。不会重做已经完成的 page 核测试。

最终冻结还需原 child 字节的明确恢复路径、两 selected adapter 原字、9 个原 snapshot tensor、独立 source/input/environment admission、原父预算函数完整 import closure、root 的有界 owner/cleanup。所有 missing 资格仍 fail closed。成功上限 40s、CPU30s、1GiB；外层45s；每次原生调用还受原 context 的 ≤1000ms cap，参数页最多4、状态转换最多6。准备和编译不在此授权内。

后续 WATCH/holdout 若恢复，由 root 对固定 identity/direct/BP 运行独立原消费者比较。本模块不读行情/标签，不复用旧 profile 为新 checkpoint 背书，也不声称已绑定 NDU、Call/Put、Continuation Q 或改善实际收益。
