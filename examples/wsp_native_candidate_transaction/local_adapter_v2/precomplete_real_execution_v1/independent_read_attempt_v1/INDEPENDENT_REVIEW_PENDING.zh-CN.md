# 原生 pre-COMPLETE 窗口独立审阅：实际回执待读

本次只读审阅尚不能给出 actual PASS。根报告唯一科学作业 `1a277c2bfc9-10ced-1c3cf` 已 succeeded / exit 0，gateway 为 11 controller + 2 patch PASS；本审阅者尚未取得其 RESULTS、ledger 或 manifest 原文。以下已读源码结论不能替代实际结果回收。

## 已完成和运输结果

完整静读 11 个冻结源/协议/请求文件，身份见 SOURCE_REFERENCES.json。一次直接 RESULTS 读取未返回内容，同路径 file_info 报 SSH 255。根随后授权的一次配置 Mac→rog-ts 只读请求已执行为 `1a277c6936e-10ced-1c409`：failed / exit 2，输出完整且持久，SSH 255，耗时 2.111915959 秒，remote stdout 0，错误为 no eligible reachable endpoint。未到达远端读脚本；没有新 native、模型、优化器、DP 或训练调用，没有新地址或凭据配置，没有第二次 gateway 请求。

## 源码确认的成功条件

`qualify_precomplete_real.py` 固定一个 Q26 recipe，请求、READY profile 和 admission 都核全文件 SHA；只在 `Journal._publish_complete` 且终态不存在时注入一次 OSError。成功必须同时满足 injection=1、RESTORED_WITHOUT_COMPLETE、ROLLED_BACK、cleanup_attempted、whole_original_gzip_restored、failure_record_retained、host_quarantined=false，以及 counts_upper=returned={controller:11,patch:2}。

控制序列应严格为 INSPECT→PLAN→BEGIN_EDIT→EDIT_RESULT(PASS)→BEGIN_VERIFY→VERIFY_GATE(1 PASS)→VERIFY_GATE(2 PASS)→VERIFY_GATE(4 PASS)→ACCEPT_LOCAL→BEGIN_ROLLBACK→ROLLBACK_RESULT(PASS)。两个 patch 分别是 147 个 expected-old 前向记录和对应逆记录，作用于完整 196×8 字节 head；原 native ledger 应有 13 个 before_native 和 13 个 returned。

`controller.rollback` 与 `fit53_adapter.restored_parent` 要求 inverse payload 与 parent 的全部 196 词逐字相等、用该 payload 重建的完整 canonical 模型等于 parent、重新读取的原 gzip 与母本逐字相等。随后 host artifact store 将已保留原 gzip 复制到独立 returned_parent.bin，fsync 并完整读回，再核完整 Snapshot 与 restored 相等。最终 qualifier 再比较 parent_original.bin 与 returned_parent.bin 的全部容器字节及原 parent artifact SHA。这里 native 证明参数字节，host IO 保存完整 gzip；没有重压缩或生产文件覆盖。

## Manifest 的必要语义区分

`Journal.finish` 先写 journal RESULTS.json 与 MANIFEST.json，再调用被注入失败的 publication。此时控制历史为 ACCEPTED_LOCAL，native ledger 已有 9 controller + 1 patch。失败清理后来执行两次 controller 和一次逆 patch，并另写 FAILURE_CONTROL_HISTORY、FAILURE_STORE_HISTORY、FAILURE_RECEIPTS、FINALIZATION_FAILURE 等。因此旧 MANIFEST 是 publication 前的记录截面，不能将它当作最后 rollback 目录的完整成员证明，也不能把它与最终目录不相等误判为此次预期失败路径本身失败。没有 COMPLETE，不能对旧 manifest 调用完成态语义。

后续应以实际 evidence/RESULTS 的 journal_path 读取失败记录及最终 ledger，验证相互一致；只有原完成态存在时才适用 read_complete 的完整 manifest 规则。冻结源码还规定任何可见 COMPLETE 均禁止后续自动逆操作。

## 当前边界

原作业状态来自根的已读证据；本审阅者的独立 actual 11/2、一次注入、196 词恢复、canonical 和 gzip 恢复、无 COMPLETE 均仍待原始回执。因此结论为 BLOCKED_BEFORE_ACTUAL_CONTENT_READ，不是原科学失败，也不是实际成功独审。

后续恢复仅允许读原 evidence，不可重放 qualification。私有 patch transcript 含完整 head 权重，不应把其全文发布到公共 Git；公开包应保存结果、计数、身份和独立比对收据。科学质量仍依赖原 WSP32 的可信历史执行，当前窗口不新增模型质量、泛化或 NDU 改善证据。
