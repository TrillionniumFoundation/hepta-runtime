# HeptaRuntime 原生 F32 盒投影：实际结果与范围

日期：2026-12-21（America/New_York）。已经实现并真实运行 `hia_f32_box_project_v1`。新核经实际HIA assemble、机器码生成、GNU ld共享链接和ELF加载，完成唯一冻结请求的39次调用，全部通过。独立审查进一步逐字核验39份原始输出，连112,489次搜索步数也与独立计算精确一致。worker与launcher均exit 0，无失败后重试。

这是存储规划的工程资格。既存B49修复候选的模型质量拒绝保持原样；本轮没有新增训练、模型前向、checkpoint候选、参数搜索、Actor、DP或NDU调用。旧 `hia_f32_patch_batch_v1` 接口和已冻结helpers未修改。

## 1. 闭合了什么

前序B49 Adam1000对照已显示：连续终点通过原盒和R4门，普通RN32存储仍可能越过坐标盒。前序研究以精确向内端点修复存储，保留原失败与第二候选成本；第二候选最终没有通过保护集质量门。本次将该确定存储方法实现为原生HIA核，避免在宿主近似浮点边界上重复试错。

给定有限F32父权重p、非负有限F64半宽η和范围内F64查询θ，计算

\[
L=\operatorname{ceil}_{F32}(p-\eta),\quad
U=\operatorname{floor}_{F32}(p+\eta),\quad
q=\operatorname{clip}(\operatorname{RN32}(\theta),L,U).
\]

p自身保证盒与有限F32集合相交。若普通RN32在盒内，它继承全域最近性；若落在L以下，则θ不可能大于L，否则L更近，故裁剪到L是盒内最近点；上界情形对称。独立坐标组合最小化盒乘积格点中的欧氏距离。等距按最终F32 word的最低尾数位为偶数处理。

输出包含原parent word、L/U、普通舍入字、最终存储字、裁剪标记和查询相邻格点。它不是一个新的GPT/REA补丁搜索：θ64来自已经保存的终点，模型质量判定仍引用此前结果。

## 2. 实际复用与原生身份

基线为hepta-runtime `e3a24edaad72815f5d3e940d4f83590c85373d30`。本轮使用独立worktree，没有混入root同时准备的Rust gate或未提交修改。

8件既有builder/common/limb文件逐字复用；只调用整数原语、有符号limb操作、精确F32/F64解码和有限F32 rank搜索的生成函数。没有调用旧Q147入口或共同终值ELF。内部采用34×64位magnitude与符号，在2^-1074格点计算；F32解码后左移925位完整保留subnormal。两次端点搜索加一次查询邻点搜索，每坐标最多96步，没有新增HIA opcode。

新HIA源码74,470 B、23函数，SHA256 `d0a5a69f58ad38e3e699d26cd43c75e8b3cd4240d7a2a3692d4c16d996d40323`。实际ELF 96,632 B，SHA256 `10b02a53d666973e9237f918848e4e2a24e307dfd44bc07f66756272208cf472`。

本地仓库另带的compiler与旧资格不一致：仅1文件相同、31件缺失、20件不同；它未被调用。实际compiler从已保存Common Interval完整证据包恢复，52件695,781 B全部匹配既有manifest，实现身份为 `1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275`。Python authoring/assembler和ELF linker仍属于可信工具链范围，本次没有证明整个compiler自举或形式正确。

## 3. 冻结验证结果

| 调用组 | 有效坐标或拒绝项 | 实际搜索步数 | 结果 |
|---|---:|---:|---|
| 合成边界批次 | 110坐标 | 10,455 | 完整输出一致 |
| 容量上限批次 | 1,024坐标 | 97,331 | 完整输出一致 |
| 非法输入 | 36次拒绝 | 不规划 | 返回正确，全部sentinel未改 |
| 已保存θ64兼容批次 | 49坐标 | 4,703 | 完整输出及旧修复字一致 |
| 合计 | 39调用、1,183有效坐标 | 112,489 | 全部通过 |

有效批次比较完整101,312 B输出，包括身份回显、12-word坐标记录、归零scratch和未用尾部。执行器仅对搜索计数word29归零后比较冻结预计bytes，并单独查上限；后验独立审查进一步核对确切计数。输入、expected header和全部canary不变。执行器核验MXCSR及x87控制字前后/恢复后相同；独立后验检查还观察到本次39份完整fenv快照相等，仍不将有限观察扩大为任意环境证明。

合成例覆盖η=±0、原始−0查询、极小F64、±2^-150及邻近F64、normal/subnormal接缝、正负中点parity、F32极值、巨大合法η、普通RN32越盒反例、盒外裁剪和1024行最后位置。拒绝例覆盖各字段NaN/±Inf、负η、有限但越F32范围的θ、超宽parent word、错误schema/容量/ordinal/绑定及buffer长度。

数值rank内部合并±0，输出恢复旧helper的明确位规则：L零为−0，U零为+0；精确零θ的RN32为+0；负非零查询向零下溢保留−0。η=-0按数值0接受。仅+maxF64可作η，−maxF64作为负η拒绝；±maxF64作为θ均因查询范围拒绝。没有把IEEE overflow→Inf解释成隐式finite饱和。

## 4. 真实49字与R4边界

原生49个stored words拼接SHA256为 `4da28a25989e429dabe73fca56b54ed39939776887c40b5f2e4642725b430f3b`，与既存被质量拒绝的修复结果相同，每坐标L/U/RN/stored四字段也逐字相同。此兼容核验不构成第三个checkpoint候选，不能使原候选借新native资格晋级。

盒最近性不保证相对另一中心的球资格，也没有证明盒与球交集中的最近F32向量。独立R参考门必须计算完整196维，包括未编辑前147维；当前owner的parent→candidate L2更新预算是另一约束。本次host精确复核：

\[
\|q-R\|_2^2=
\frac{3058636715047836780533}{295147905179352825856}\le16,
\qquad
\|q-P\|_2^2=
\frac{11829854117389441913}{1152921504606846976}.
\]

两项都是**平方范数**。前者精确复现旧完整196维证书，不能称新增native R4资格。另有两个196维人工控制：q=P而R仅在未编辑坐标相差5时，parent平方距离0、R平方距离25；q=R而P在可编辑坐标相差5时反之。两例均验证完整维度与未编辑字不变，防止只查49维或混用中心。

## 5. 实际调用与资源账本

| 项目 | 本轮实际 |
|---|---:|
| 符号源码生成 | 1 |
| HIA assemble | 1 |
| 顶层emit / compile wrapper内部再emit | 1 / 1 |
| GNU ld版本查询 / 共享链接 | 1 / 1 |
| 目标ELF加载 | 1 |
| 目标调用intent/return | 39 / 39 |
| fegetenv/fesetenv | 117 / 39 |
| 新模型、训练、搜索、checkpoint候选 | 均0 |
| 旧科学key与旧native资格重跑 | 均0 |

输入与参考准备CPU0.512753296秒、wall0.621896931秒。worker自身CPU1.156729秒，已回收linker子进程CPU0.078592秒；wait4对worker树观察为1.249177秒，两组有包含关系，不能相加。launcher自身CPU0.219092秒。互不重叠的“输入准备＋wait4＋launcher”口径为1.981022296秒CPU，排除源码编写、哈希读写和独立审查成本；这些审查计数另留原件。

唯一fork至回收wall1.425903485秒，launcher总wall1.591663077秒。worker最大RSS50,844 KiB；采样RSS和峰值54,095,872 B不等于cgroup聚合峰值。使用本地已恢复工具链、CPU8、nice15，保持每进程CPU30秒/AS1GiB、45秒进程树wall及55秒外层边界。没有占用desktop Rust gate，也无GPU任务。

## 6. 独立审查与原件

预执行独立审查核209文件、6项宿主身份、7件原参数来源副本、39份完整预计输出、1,183坐标及两个196维参考中心反例，使用独立闭式指数/整数整除参考。原件 `INDEPENDENT_REVIEW.json` SHA为 `52387afb3cd56c9e1e3662b68182cde1cfa0a2569088b38e9711a7e8e951e26b`。

执行后的独立审查直接读取全部39份原生bytes，逐字及确切搜索计数均一致，209 pins事后保持。审查没有再次调用native或模型；结果 `qualified_native_v1/INDEPENDENT_EXECUTION_REVIEW.json` SHA为 `f2ffcebaa2c53c6f9976048d3b84943800291b69653662235e5a3bab4f3a91e8`。

唯一执行key `wsp-f32box-native-functional-20261221-4f65-v1`。协议SHA为 `1a08537347b56fc885d65c38d2a865c276d4b1e951ab6c2a36fef23e08ae8360`，请求SHA为 `93313a5a0b4861da7f0e781be1b9d80b4fa9bc31867eb65a2221a5d0a22f48f0`。worker RESULT SHA为 `67738893adafdc2aca7ea66ab83a06b89c462267b76c51972389cc462b837d7e`，launcher RESULT SHA为 `0340cc7784219aa4726955737f53eb8d9b24a96aa2a16b6fd6a436b8808a3141`。

全部原参数输入、逐坐标期望/原生输出、ELF、完整compiler closure、原日志及17件独立审查材料收入私有证据包。Git只发布代码、方法、协议、身份/标量汇总与审查报告，不发布checkpoint、真实逐坐标参数bytes或样本特征。Library文件名、ID与SHA见发布时追加的retention记录。

## 7. 仍需独立闭合的接口与科学问题

本交付是可执行的纯planner ABI。生产MCP的类型化规划消费者、对独立R来源的完整认证、native R4门和模型收益/NDU准入不会因此自动完成。后续接入应让planner输出作为精确edits进入既有owner，再保留完整回读、质量门和恢复；不在旧patch写入阶段暗中裁剪replacement。

前序B49质量退化与共享终端读出限制仍在。重复同一个训练终点、反复评估同一已曝光集或改变η/半径，不能被本次功能资格包装成能力改进。对于状态表示、First-Passage/Reset、Call/Put、Belief、Continuation Q和NDU，需要各自有可辨识的目标与结构合同，本轮没有借存储正确性替代这些质量证据。
