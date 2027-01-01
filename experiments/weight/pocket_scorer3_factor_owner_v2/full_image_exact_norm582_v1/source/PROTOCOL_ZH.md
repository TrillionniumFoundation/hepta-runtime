# 单次原域精确预算协议

## 固定科学范围

一份已保存 adapter，选择为 DIRECT_RIDGE 或 BP_FIXED_BRIER，在新 config 中先固定。不得在本阶段读训练/测试/old72/WATCH 数据或质量结果选择候选。输入原件只读：starting child safetensors 9988 B、一个 selected adapter 9988 B、原九 tensor snapshot 的十一 part 和 5628 B manifest、原绑定的模型/桥接/预算消费者源码。metadata binding 的其余训练或数组记录不被遍历读取。

完整层顺序固定：

| 层 | 形状 | F32 字数 | 页数 |
|---|---|---:|---:|
| scorer.1 | 768×768 | 589824 | 576 |
| scorer.3 | 1×768 | 768 | 1 |
| act_head.2 | 2×256 | 512 | 1 |

三层页数 578。每层按连续 offset 分页，无遗漏、重复或采样。三次 layer merge 各消费本层完整页；一次 global merge 消费全部原始 578 页。每次参考计算与 native 输入的 SHA/完整字节绑定，且 native 输出原字必须等于独立整数输出。四个最终 decision 可以为 PASS 或 FAIL；不能把返回 status 0 等同门通过。

## 一次同图像 CPU 观察

使用原成功 SDK4/10 中的最小原 norm receiver，不构造 NN/LoRA/Linear 或 encoder。它从真实原字恢复父矩阵、base/bias 和 child 六因子，再把唯一已保存候选 A 写到私人同地址张量。

观察原未修改 norm_report 的三个直接 full_effective_weight 返回，核函数 code object、receiver、顺序、shape、CPU/F32、连续和无梯度，并保存原字。父矩阵在调用前后逐字相同。原 norm 返回后 finally 恢复 starting child A，核全部六因子、base/bias、parent、地址和方法身份。不得从硬终止推断恢复完成；生产或共享模型文件没有写路径。

原 gate false 是合法的已完成原门拒绝：保留捕获及恢复证据，后续 6path capture、SDK constructor、lease、Python exact reference、native 全 0。全局过程 exit 0 不表示候选被接受。

## 正式 API 与实际权限

原固定 compiler 为 TrillionniumFoundation/Hepta@329f2fa161091262ae6f24bff91256a66047e4f5。所有 selected_* 和所有有效 HEPTA_HIA_*_MANIFEST 必须实际为空；不清空配置，不开启 installed selfhost_execution，不冒充已安装服务。

真实 r4 成功 store 是保留 generation 的唯一来源。原两 lease inactive，不能复用。先核原 SQL SHA 和已归档主体，再用原 acquire_slot 新发两 lease；invoke_lease 和 release_slot 都是原 SDK。代码字节、Core、ABI、context、compiler/target/backend/profile 和 runtime 要逐项匹配。这里只新授权一个含六图像的 artifact root，path max 8MiB、symlink 拒绝和原其余 profile 不变。artifact-profile 的 root digest 必须明确改变，不能宣称与旧 profile 全字相同。

六张 F32 图像均通过原 source.kind=path 正常 API；临时 helper 只对原 capture_path/stable_read 的固定 code/namespace、实际 parent fd 和六个冻结顶层文件做审计许可。任何其他相对读取保持拒绝；SDK、posix 和原 guard 源不改。新文件生成后再加入 frozen，之后禁止写入。

一次实际 invoke 的 readbuf 内容来自正式保留的图像页，mutbuf 初始化为 0xa5。返回的两份 invocation-buffer 都必须真实存在原 store，input 原字不变、output 等于独立整数参考、metadata 对应本 lease/function/argument/generation。失败 output 不被后续 merge 消费。

## 计数与资源

完成完整域时：

- 1 次原 CPU norm，3 次原有效矩阵计算，1 次保存 A 私有安装与1次精确恢复。
- 6 次正式完整图像 path capture。
- 578 Python page reference、4 merge reference；591104 pair、1182208 F32 word 解码；merge 读取1156页记录。
- 2 次真实 acquire、2次 release；578 page native、4 merge native，共582。
- 582 disposable native 子进程；新监督 worker 另1个。新 emit/compiler/VM/evaluate/adopt 均0；原构造器 discovery/Core 检查不冒称0。
- 原有2个代码artifact共52408 B；按原 runner 每次写临时 program.so 计12837632 B。传入 native 的buffer共4932416 B，mutable output共94016 B；其他临时 JSON/文件系统/系统缓存 IO 实测或明确未知，不能冒称仅这些IO。
- 不生成统计样本、不选 seed；SDK UUID/OS entropy/Torch import 不能被笼统标0RNG。

拟定独立新资源：owner入口至成功最终 fsync 600s；清理硬截止608s，外部 provider 610s；一核CPU100%，task实际内存1GiB，worker虚拟地址4GiB。worker CPU soft550/hard551，owner soft15/hard551；外部单核和610s覆盖全部孩子CPU总量。每个原生子进程仍按原 retained context 10000ms/256MiB，不提高旧API限制。单文件64MiB、全新owner证据128MiB、SDK关闭store复制64MiB、日志各1MiB、journal32MiB。父/子入口和最终库存均检查期限；worker退出后仍检查日志与全证据尺寸。

普通 invoke_lease 不扣 evaluate 的 execution_budgets 累计账；本协议不伪造扣账。该旧表两行保持原字，582的全部成本由新owner/provider/runner记录单列。

## 失败、SQL 和缓存

生成前后源/原输入/92 runtime key files 和显式GNU ld 全SHA重核。失败 snapshot区分已发attempt/entry与已返回completed计数；后者仅是已完成下界，pair计数只在整页整数参考完成后记入。计数0不说明尚未返回调用做了0工作。未知 lease/child/request留原 journal、SQL和host cgroup待只读回收，不自动重试、不退休历史 UNKNOWN。

成功需旧所有 SQL 行保持不变、旧 generation/context/预算表不变、恰两个新 inactive lease。只允许指定profile/discovery/input/invocation-buffer和读/捕获请求等新增行。关闭原 store 后复制完整原字与manifest到本次私有owner目录；不从局部日志冒充全归档。

首次基线 SQL SHA严格绑定 r4成功188416B原库；成功后库有新行，第二候选或重试不能通过旧SHA。第二独立范围必须新custody与新审查，不改本次账、不把原owner改成可重复服务。

本轮不使用跨执行的有效矩阵或范数结果缓存。未来可依据完整immutable identity研究缓存，但原parent/candidate/方法/profile/runtime/owner epoch任一变化均需失效。当前代码不授缓存跨版本复用资格。

## 准备与发布

本包只有源与静态检查，source-review false模板不授科学执行；Root须新签显式科学许可。实际产物保留private原字，公开投影只删除能力/nonce等值并标原SHA/投影SHA，原SQL/lease_URI/journal不公开。既有r2/r3/r4失败/成功证据不改；禁止重跑旧90案例或旧10事务来给这582凑成功标记。

新增协作排他门：Root须明确原retained store本阶段独占；worker在核原SQL前对同一实际inode取非阻塞flock，并持有至最终关闭。所有采用本源码的新范围不能并行共享该基线；这不是对不遵守锁协议的任意外部进程或OS攻击者的隔离宣称。SQLite仍使用原连接/事务/权限，没有改其实现。
