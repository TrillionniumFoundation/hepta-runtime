# A 与 AXIS1 的真实 t4 点对齐

本次只做已有原件的精确代数观察，不重新运行 Actor。输入固定为 172 个角色、30,137,746 字节；包括原 A、已接受 AXIS1 的完整 checkpoint 原字节，32 个实际 t4 文件，原32世界的 INPUTS/FORWARD/SUMMARY，以及 AXIS1 实际全分数文件和双方 owner/manifest/COMPLETE。

t4 来自原 predict 第二次 MatMult 的返回数组别名，已经在原捕获执行中通过原 H49、q、p/logit、动作及 mass/bank 摘要的逐词门禁。此程序仍独立核全部原件身份和链路，然后计算精确 RNE(t4+b2)。每状态对 A 与固定 AXIS1 都核四个 readout 词、完整六个 score 词及 first-legal-index 动作。p、logit、STOP 与两个终端词直接对已有实际原词，不重新调用 exp/sigmoid。

任一 RNE 词或动作差异都被计数并保留第一批私有见证。科学观察可以完整结束为 COMPLETE_POINT_MISMATCH_NO_BOUND_ADMISSION，但这个状态不允许后续 B&B 使用 AXIS1 作为 captured 模型下界；它不是工程失败，也不能替换为 stored-score anchor。只有全部点对齐才能完成相应固定策略/原根值的来源连接。

原根值与尾风险来自此前实际 AXIS1 和独立根审。本次只重组根均值及已报风险符号，不做第二 DP、尾分布或新风险计算。后续 B&B 应再对原图和现成选中策略值作非递归等式验证。即使两点逐词一致，也只证明两个点；原 Actor 全 bias 盒上 MatMult/hidden 不变性仍是单独的理论与实现合同。

## 实际运行边界

作者仅写源码与读取既有 Git 原文，未执行 AST、资格、数据扫描、RNE 点核或主机调用。root 审源码后才可使用 control/REQUEST.json 与 H_REQUEST_PENDING_GO.json。目录必须 create-only，失败或 UNKNOWN 不换 key 重投。

单 CPU、512 MiB、CPU 60/61 秒，科学接收 75 秒、alarm 90 秒，owner wait 95 + reap 5 秒，外层 110 秒。RNE addition 精确120,528次，不含任何原神经网络运算；其余源数据完整性比较另外记账。结果和32个私有点 spool 均需完整保留。

wordbox.py 与已实际通过24项纯资格的版本逐字一致。这不代表新 IO/authority/point adapter 已被旧24资格执行过。中点分支12项资格及真正有限 B&B 是另一冻结阶段；本程序不会触发它们。fresh12、已接受候选和生产采用指针均不更改。
