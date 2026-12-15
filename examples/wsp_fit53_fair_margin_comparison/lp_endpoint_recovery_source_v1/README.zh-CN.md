# 原失败 LP 的独立 endpoint continuation

本目录未执行任何科学或资格任务。原 v3 的 LP 已实际调用一次并返回 status 0；其 RAW_DELTA 和 MARGINALS 已被原 supervisor 的 OUTPUT_SEAL 固定。随后 NumPy bool_ 在 RESULT JSON 编码时触发 TypeError，原 worker exit 1、无 RESULT/COMPLETE。原 pair 正确把它列为 NO_TIMELY_COMPLETE_WORKER_RESULT。这段历史保持原样。

## 新动作的确切范围

新脚本只读原 11 个绑定文件与原 LP 12 个 opaque members，共 23 次原文件读取、最多 8 MiB。先核所有 bytes/SHA、旧 source seal、prepare/pair/request/intent/STARTED/environment/supervisor/ledger/FAILURE 交叉链接，并要求原 slot 仍只有那 12 个文件加 OUTPUT_SEAL，拒绝新增的成功记录。supervisor 必须 reaped、exit 1、未超时且不接受为 timely success。四条 ledger 的最后 worker_complete 是 RESULT 写入前的阶段事件，不是事务成功。

之后才解码原公共 affine packet（6 成员、220500 个 A 词、1500 exact RHS、1500 b64、147 原父 Q 词），以及原已封存的 147 个推荐增量与 1500 个 marginal。没有 NumPy/SciPy 导入，没有优化器、梯度、模型、H 生成或 DP。源程序检查这些模块没有被导入。

使用原 v3 未改变的 exact.py，以 p_i=max(0,-marginal_i)/sum 得到 simplex，保留 residual L1 项，分别在 Rwork 和 R0 验证 signed primal/dual。求解器 status 0 不被当成数学证书；原 b64 与 exact RHS 的区别保留。上下界只证明这个固定 affine box 的结论。

使用原 candidate.py 的共同 projection、一次 F64 加法及 gzip mtime=0 规则，**首次**生成 direct_lp_RECOVERED_CANDIDATE.json.gz。它不是恢复一个原来存在的 gzip：原流程没有走到 candidate 创建。记录新的存储词差、outside-Q/Belief/canonical 身份、回读及实际 R0/Frobenius 检查。原 A、原 PG、原 LP payload、旧源码及旧 COMPLETE 均不写。此新增 candidate 成本和 certificate CPU/wall 必须加入比较总成本。

## 原结果与新结果不可混写

新报告 status=POST_FAILURE_LP_ENDPOINT_OBSERVED，original_worker_success 永远 false，original_worker_status 保持 WORKER_FAILED_NO_RETRY。原 t、迭代数、message、函数内 CPU/wall 未成功序列化，报告明确未恢复；不能由新证书反推成原字段。原 supervisor 的实际 CPU/wall 继续保留。

PG 只引用原 pair 中已完成的唯一 candidate 身份和证书，不重新优化、不重新编码、不重新计算其 certificate。两臂共享 upper 是原工作结束后的报告比较，不会回传给 optimizer。Phase2 可绑定此 recovered endpoint 和原 PG，但必须同时保存两种 provenance，不能把原 LP worker 提升为成功。

## 数学与可信边界

给定任何 p>=0、sum(p)=1（包括 cap 行），对于盒内 delta，f(delta)<=p_cap+sum(p_i*b_i)+R*||sum(p_i*A_i)||1。原 exact.py 在原 exact RHS 上核这个公式，不要求原浮点 dual 完全满足消元条件。Primal 使用实际 F(new_word)-F(old_word)，不是请求增量。负 signed margin 仍不能算原非负 t 问题的可行 primal。

这个验证信任固定旧源码及其归属的原执行证据，逐字绑定它们；它不是恶意同用户主机篡改的远程 attestation。所有新数值运算仅是 exact endpoint certificate 与首次固定规则序列化，0 新 LP/PG。full-forward、NDU 和生产采用始终不在这一步通过。

## 执行入口与预算

1 CPU，1 GiB，CPU 120 秒、wall 180 秒；唯一新 out 原子 mkdir，失败保留且不自动重试。沿已有本地/HeptaCompute 执行通道，不增加运输框架。

入口：run_recovery.py --request <ACTUAL_REQUEST> --request-sha256 <actual SHA> --source-seal-sha256 <seal SHA>。REQUEST_TEMPLATE 的两个 null 必须由 root 按最终源码 seal/protocol 填充并先审核。out 在原 evidence 和 source 之外。当前请求未物化、未派发。
