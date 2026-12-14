# Local HIA adapter v2：COMPLETE 发布边界的 8 项主机资格

最终源码由提交 `b67c64f3ec9b19af93a7e7731f29972a6044b740` 固定；源码协议 SHA-256 为 `6e409bcbcb8cbf1588c512e2b1b35bea5bbe1859556ad0cc5463fb5557d5a7c4`。本次仅执行新的 8 项合成主机检查，全部通过。原 v1 的 28 项检查与原 checkpoint 资格的 48 次原生调用均未重跑。

## 实际执行

唯一资格任务 `1a276a9e305-10ced-1b38f` 返回 authoritative `succeeded`、exit 0、完整持久日志。资格子进程耗时 0.1399014260387048 秒；内部启动、等待和日志保全共 0.21867596602533013 秒。外层在执行前核验固定 Python ELF、19 个源码与元数据成员，并完成 13 个 Python AST 解析。

RESULTS 为原始 1962 字节，SHA-256 `e3fc2b01786e729a7b33cf61dd28480387b7acfe605450d534dcadca7fa8e166`。8 个检查依次覆盖：

1. 已接纳但尚未发布 COMPLETE 时，已知状态可以触发一次有界清理。
2. 磁盘拒写导致清理不确定，不能声称持久回滚成功。
3. 原生调用缺少返回时，不触发猜测性 inverse。
4. 主机已经隔离时，不触发额外 effect。
5. COMPLETE 已经发布后，仅只读核对原始结果，所有文件保持不变。
6. 无法确定 COMPLETE 是否存在时，不触发额外 effect。
7. 已经恢复时，不执行第二次 inverse。
8. 正常路径原子发布 COMPLETE 并读回。

测试中的 transaction、ledger、store 和计数器均为明确标注的合成对象。它们验证控制分支、资源生命周期和 journal 的发布边界。本次实际 native、模型、solver、DP、checkpoint JSON 与数组解码全部为 0。表中模拟 11/2 的计数不等于实际 HIA 调用。

## 尚未由此证明的层

真实 Q26 checkpoint 的 pre-COMPLETE 故障窗口仍需独立的具体 READY profile、原始证据 owner 接线与执行请求。预留单次真实路径为 11 次 controller 加 2 次 patch；截至本报告并未执行。此前已经完成的三路径真实 checkpoint 资格继续作为独立历史证据，不替代这个新增工程故障窗口。

profile 的目标、pipeline 与 typed NA 仍须经过操作方审阅；源码 SHA 或指标摘要相等不会自动授予科学 PASS、READY 或采用权限。该 adapter 保持 local-only，未注册 MCP/server endpoint，未替换生产 checkpoint。

## 保全

随后唯一元数据保全任务 `1a276ad2319-10ced-1b3c9` 仅读取原文件并构造归档，exit 0，耗时 0.0338621890405193 秒；没有再次运行检查。139 个原始文件共 279795 字节保留完整，并再次核验 14 个冻结源码。归档含 145 个成员，197366 字节，SHA-256 `b6a9e19e232a437e4decab1a1f0a7df70c73c0710d138225efe43c897ea301d5`。

归档生产者逐成员进行 CRC、完整字节与 SHA 核对。收集端通过固定文件版本读取 4 个区块，并单独重算全部区块及完整归档 SHA；没有把这次字节审计算作新的资格或科学实验。完整归档、原始日志、原始 8 项结果、源协议、实际 H 请求和保全源码均有持久身份。另有 7 个小型 base64 分片，可在本地环境恢复后逐字重建；恢复不得重新执行资格。
