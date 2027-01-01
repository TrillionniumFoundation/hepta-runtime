# 全矩阵精确范数 582 次原生结果：独立保存证据审计

## 结论与适用范围

本次独审通过。完整六份 F32 矩阵中的 591,104 对 parent/candidate 元素已独立解码；578 个分页和 4 个合并的完整输出逐字节相符。原 journal、保存 buffer、SQL、代码及租约的关联也通过。

这是一个**已经保存的 DIRECT_RIDGE 候选**的附加范数资格。原 CPU norm_report 门仍保留，新的精确整数门与其取交集。没有再次执行模型、训练、SDK、native、VM、原浮点范数或 effective matmul。没有读取原 72 行特征/标签或未来 WATCH 监督。它不升级整个 whole-A 域，不证明 nested F32 前向等价，也不产生新分类、Brier、ACT 或 NDU 质量结论。

独立审计唯一任务为 1a2d1ba2fbe-5600-107f，请求摘要 f52573bba85ef987663f48a21f62cfcffc5d20d954067e9a46fe3512cc55e800。真实终态 succeeded、exit 0，output complete/durable、terminal publication confirmed；未超时、未取消、未自动重试。源先冻结并经 Git 原字读回，后唯一派发。

## 完整覆盖

| 对象 | 已完成独立检查 |
|---|---|
| 原运行目录 | 2,443 文件、30,735,621 B；原 manifest 的 2,441 项，加 manifest/terminal 两件，全部 SHA256 和稳定读取核验 |
| 原冻结 source | 38 文件、679,464 B；source freeze、review、config、root admission 关联一致 |
| 完整 F32 矩阵 | scorer.1 的 589,824 对、scorer.3 的 768 对、act_head.2 的 512 对；六份文件共 4,728,832 B |
| 独立整数重算 | 1,182,208 个 F32 词、578 page、4 merge；merge 共遍历 1,156 page records |
| 完整原生输出 | 582 份、94,016 B；全部逐字节等于独立 oracle，而非仅检查 status |
| 原调用输入 | 独立重建 4,932,416 B，核全部顺序、偏移、切片与完整 hash |
| 保留 buffer | 1,164 份 readbuf/mutbuf，完整原字及 SQL 中 lease/generation/function/argument 关联均核 |
| SQL | 两个已关闭数据库副本以 readonly/immutable 打开，逐表与保存 JSON 相等 |
| Artifact | 原 83 个原字保持不变；当前 1,255 个保存 artifact 均核定 |
| 租约 | 两个原 lease、两个新 lease 均 inactive；没有打开或写入 live store |

上述 source/manifest 核验不等于再次读取所有当初外部 runtime 或 base checkpoint。那些原执行 postcheck 按真实回执保留，本次未扩大数据访问。

## 独立 oracle

原生产 reference 用 F32 符号、指数、fraction 移位解码。本次没有导入它，而用标准库把每个有限 binary32 精确扩宽到 binary64，通过 as_integer_ratio 恢复精确整数，并核 F32 原词 roundtrip，包括正负零。有限 binary32 均可由 binary64 精确表示。

令 w = I × 2⁻¹⁴⁹，重新计算 S = Σ(I_candidate − I_parent)²、D = ΣI_parent²。父锚始终是原完整 effective F32 parent 矩阵，不是 A 因子，也不重设为 child。所有 parent 形状、字节数和 SHA 与原 fixed plan 相符。

保留原 binary64 阈值位值，k = 5764607523034235；逐层 q = 60、全局 q = 61。比较为 S × 2^(2q) ≤ D × k²，且 D > 0。没有重新调用 sqrt 或 pow。Page 160 B、merge 384 B 都完整重建；全局使用 578 个原始分页记录，没有以三层 PASS 标志替代全局范数。

三层和全局的精确结果全部 PASS。263,928 B 的私有逐页整数证书 SHA256 为 da49db1b28372bb41a1018764a628563558c783ecace4d10fa5d207087b10c44；不公开其中的私有 S/D。

## 原调用与生命周期

Journal 共 **2,352 事件**：582×4 个 native intent/entry/return/terminal；2×4 个 acquire/release 事件；8×2 个正式工具事件。所有配对、先后顺序和保存 receipt 一致，没有未返回 intent，也没有失败/UNKNOWN 事件。两个新 lease 在全部 native 返回后释放。

原十张表中的所有旧行保持不变。新增 artifacts 1,172、profiles 1、requests 6、costs 8、leases 2；contexts/cursors/slots/versions/execution_budgets 均未新增。新请求和成本项均只涉及 completed 的 describe/read/artifact，未出现新增 code/evaluation artifact。

新 profile 仅对应显式有限 artifact 输入根。保留的 page/merge native 原字分别为 22,000 B / 30,408 B，ABI 和 context 未变。本轮没有编译或 VM reference 调用。

不能把 582 次 invoke_lease 说成已经计入 evaluate budget ledger；该表逻辑未变。实际预算来自新 owner 及每次原 context 的 10,000 ms / 268,435,456 B 上限。独审明确保留此区别。

## 实际成本

原 owner 终态记录的是 terminal fsync 前前缀 113.351788161 s；owner CPU 约 0.388054 s，回收 worker CPU 105.236623 s。这些嵌套量不相加成端到端成本，也不是本次独审重新运行的成本。

本次整数及身份审核至 review fsync 前约 1.891802089 s；连同完整私包生成、CRC 和描述符写入，到 terminal fsync 前 **2.600624962 s**，CPU 前缀 **2.163446 s**。外部真实 exit 0 另行确认。120 s / 1 CPU / 1 GiB 是固定上限，不是实际消耗声明。

审计共 8,604 次稳定文件读取、106,235,414 B（含重复身份检查和归档）。这是实现级 I/O 计数，不是新样本数。显式 RNG/模型/训练/SDK/native/VM 调用为 0；没有宣称 Python 启动的全部 entropy 为零。

## 恢复与结论边界

原 source 在同一次 norm_report 的三次 full_effective_weight 返回上观察完整 F32 矩阵，并在 native 范数调用前恢复 A、其余五因子、base、bias 和父锚。独审核定这些冻结 source、保存 observation、输入 SHA 和原生 buffer 的关系。**没有再次观察已退出进程的 RAM**；恢复结论是来源绑定的保存观测，不能冒称又执行了一次恢复试验。

原 r5 与 norm90 历史状态不改。本次不能证明任意新权重、一般 native refinement、全域 forward 误差、fresh-data 泛化或 NDU 收益。它不授予生产采用或订单权限。

## 原件保全

FULLNORM582_SAVED_AUDIT_COMPLETE.private.zip 为 12,272,985 B、2,494 members，全部 CRC 通过，SHA256：

89a9eb994fd7aa22bd8586b6f5cc50217fa34310385a4efca4f7cced1e51cd98

包内为原完整运行目录、核验过的 source/config/review 与审计文件。AUDIT_TERMINAL、archive descriptor 和 provider tool response 是归档完成之后产生的包外补件，会另行保全，不能称它们已在上述 ZIP 内。

公开主独审 JSON 为 8,097 B，SHA256：

670de16be08cab9e8660dc637e6e06e0975c8cd9a94b0f840ed6c6f1789d9650

公开材料只有源、聚合和 hash；完整矩阵、整数细节、SQL、capability references 仅保存在私有证据包。
