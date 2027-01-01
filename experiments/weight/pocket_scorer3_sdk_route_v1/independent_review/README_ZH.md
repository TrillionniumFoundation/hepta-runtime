# Pocket 768 因子原生事务：隔离 SDK 源审

固定源码树 7b3c5d32e574879a2edb577e0986bfc1473de01c、freeze SHA 62bc4b06deb99c17f67647af1e9910e0c440fc05d48817a54abd04a3dd23ca61。六份执行源和三个合同完整读取，九项冻结原字全部匹配。源设计通过，允许 root 先执行一次有界 metadata；后两阶段须各自真实前置结果和 root admission。

计划资格为 2 emit +2 encoding 重编译、4 VM、4 native、2 对 lease；事务为10 native、2 原 norm、另外2对新 lease。metadata 无 emit/VM/native/lease，但原服务构造含 discovery 示例验证和 assembly round-trip，不能称所有 HIA parse/verify 为零。

两个保存候选只操作 scorer3 A 的1×768 F32。共有六因子，未改的五个包含 B；冻结协议“B 和其余五个”是文字不精确，不扩写集。原 parent 有效矩阵锚、原 norm、原 SQL/CAS/page/inverse 不变。政策拒绝采用并恢复完整9988字节，不声称收益或生产 tensor 修改。

本次没有执行新源码、编译、VM、native、模型或候选操作。完整492编译器源的远程重散列尚未由本审阅执行，metadata 必须消费实际 freeze 并前后逐项核验。完整范围、资源边界和前置条件见 JSON。
