# 未用单元单次编辑：独立静态审阅

## 范围与结论

本审阅只完整读取三个冻结源文件，未 import 编辑器，未读取或计算新 H1/logits，未调用 LP、前向、反向、训练或测试。静态读取原工具为 0ddf99。审阅对象：

- unused_unit_single_edit.py：12,460 B，SHA256 4620c3b33b14c36dfd42f52aaaa3b3e36b0dd83e4e2b92efe90a87a4dfbb66be。
- Unused_Unit_Single_Edit_Protocol.json：1,896 B，SHA256 d9d9c959bb6335cfe9a606d02c9bc895682516d167b6fa151e0f7758a24436f0。
- Unused_Unit_Gradient_Lock_And_One_Edit_ZH.md：8,395 B，SHA256 15a210a3944318f7350a1e69498fa147ce50144f20a1ab2ab25a317768db531f。

零单元梯度不变性和实数单 LP 的符号均正确，未发现要更换目标、增加候选或改动三臂比较的理由。执行封套冻结前有三项具体实现/记账问题需要处理；它们不改变原数学规划。

## 1. 梯度不变性通过

当 incoming、bias 和 outgoing 同时为零，有限输入/中间量下激活为数值零，输出连接的梯度为 activation×upstream=0；输入和 bias 的梯度含 outgoing=0 因子，故也是零。其他单元可以继续训练，此归纳不要求第一隐藏层固定。零 Adam 一阶/二阶矩、正 epsilon、无外加噪声、weight_decay=0 保持这些参数数值为零。原论文对 PyTorch ReLU 零点导数的引用与该证明相容。

这里证明的是数值零/功能不激活，不必额外声称全部暖启动参数在每步仍保持正零的位模式。patch_arrays 对独立 A 的初始正零作字节门，是另一条更具体的来源检查；两者不冲突。

## 2. 目标与保护约束通过

令 s=+1 对应目标类1，s=−1 对应类0；固定 outgoing=(-s/2,s/2)。理想新增 logit 差为 s·ReLU(phi·v)。目标原误判给 epsilon−s g_t>0；令 phi_t·v≥epsilon−s g_t，确能使目标有正的符号余量。

保护相反标签时：

- 目标类1、保护类0：原 g≤0，cap=−g≥0，phi·v≤cap 等价于 ReLU(phi·v)≤cap，弱相等仍选类0。
- 目标类0、保护类1：原 g>0，cap=g−min(g/2,epsilon)≥0，理想运算中保留严格正余量。

同类原正确行在理想模型中只朝正确方向移动，无需规划行，但实际 gate 仍逐行核全部原正确训练样本，这一点必要且已经实现。max_rows=70 正确：1 target+最多31 opposite-class protection+38绝对值行。19个 incoming/bias 加1半径变量，共20维。固定 r≤4 是本编辑族的 L∞ 盒，不应解释为任何旧任务的完整参数 L2 半径。

首次原错误只由冻结顺序的训练 logits/labels 确定，没有测试输入参数或重新选错例路径。成功时仅一个 endpoint，不 clip、不 nextafter、不重试。连续 L∞ 目标与 F32 存储结果的最优性也已正确分开。

## 3. 需修正：当前存在第二次 F32 cast

propose 中 x[:19].astype(float32) 是候选量化；gate_actual 又执行 incoming.astype(float32).astype(float64)。后者是验证用途，没有生成第二个候选，但不能把全程序描述为只有一次 F32 转换，也不能只计19次转换而遗漏验证 cast。

最小方案二选一并在新版本说明：

1. 保留唯一候选量化，gate 用已保存19个 F32 原字、独立整数提升/完整 F64 原字比较验证；不再调用第二次 F32 cast。
2. 保留现 gate，但计数明确为19个候选量化和19个幂等资格转换，“一次”限定为候选生成次数。

第一方案更贴合当前 protocol 的字面一次 RN32。无论采取哪种，不需要改变 LP、增加候选或重跑任何现有实验。

## 4. 需修正：异常与非有限 endpoint 的留存次序

当前 linprog 调用没有捕获后返回/交出已有 record。若 solver 抛异常或协作预算终止，调用者即便保存 traceback，也无法从返回值取得已经组装的 A/b/target/solver_calls/warnings。源注释要求完整训练-only LP record，故后继 worker 需要明确获得该失败前缀。

另外 incoming 转 F32 后，在检查 finite/radius 之前，代码先构造全部 Fraction 残差。若有限但失格的原 x 溢出为 F32 inf，Fraction.from_float(inf) 会先抛异常，原 STORAGE_DOMAIN_REJECTED 分支不会到达。

建议：在求解前将固定问题记录交给 caller 的 durable writer；solver 异常时记录调用意图、时间、warnings 和异常而不重试；实际返回对象先留存。量化后先核有限与 radius≤4，再算 Fraction 残差。拒绝依旧是唯一 endpoint 的拒绝，不能据这些异常重解、裁剪或扩大界限。这是证据完整性修正，不是数值成功的保证。

## 5. 需补齐：gate_actual 的完整结构前置门

patch_arrays 已严格验证 baseline 的三层形状/dtype，但 gate_actual 自身没有核 edited_W/edited_b 的完整数量、形状和 dtype，随后用 zip；短序列会静默截断。虽然可信 patch_arrays 当前返回完整列表，最终“全部非支持字不变”的独立 gate 不应依赖 zip 恰好没有截断。

最小修正是在字比较之前核 W/b 均恰3层、各形状与原件相同、全部 float64；old/new logits 同样固定 float64/finite，labels 必须是32个合法二分类整数。新候选序列化和 readback 仍由 caller 绑定，gate 接收到的必须是实际存储后、同一个原 forward 得到的参数与 logits。无需增加任何模型前向。

## 6. 浮点规划口径和下一输入绑定

源码 gap、target_lower、reserve 和 cap 使用 F64 算术；精确 Fraction 残差针对的是这些已经存储的 F64 A/b，并非自动等于以实数精确 logit 差推导的未舍入约束。极小正 g 的 g/2 也可能在 F64 下归零。因此正文的严格余量结论应明确是理想规划命题；实际候选的最终权威仍是32行原 argmax gate。当前正文已经区分实际前向，本条只要求保持这种边界，不把“有理残差通过”升级为未舍入理想余量证明。

若舍入后 LP 残差有负项但32行实际分类 gate 通过，现设计允许接受；这是正文已指定的“规划诊断≠实际接受门”，不是误漏一次拒绝。实际目标 margin 必须完整报告；协议 epsilon 应叫 planning target margin，不能被读成实际接受时必须≥epsilon 的另一条未实现门。

后续输入应绑定本次三臂唯一 A 的实际 NPZ/参数字、训练32行的原顺序与 Z/y，并把新取得 H1 和原训练 logits 的 producer/调用数列入后续独立预算。本审阅不把它们说成三臂已经额外计算的原件，不替后续 LP 准入。

总体：数学主干通过；先收束以上 conversion 记账、失败记录与完整 gate 形状门，最终 caller/输入/请求另审。当前新科学调用仍为0。

