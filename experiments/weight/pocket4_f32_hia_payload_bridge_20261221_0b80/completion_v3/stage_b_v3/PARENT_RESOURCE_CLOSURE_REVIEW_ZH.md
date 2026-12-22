# 根代理对 F32 v3 子进程资源闭包的审阅

审阅时间：2026-12-22 07:19 UTC。仅本次隔离研究副本事务；不涉及生产模型、交易或服务。

已完整读取 V2_TO_V3_SOURCE_DIFF、SUBPROCESS_RESOURCE_CLOSURE_ZH、完整 PROTOCOL_DRAFT、完整 protocol diff、STATIC_REVISION_CHECK、PREPARED_LAUNCH_DRAFT，并完整读取固定参考 rea_model_worker.published.rs。协议草稿 17071 B，SHA256 a58b411e49654f5d18bfa7429710c9e4fefe216497ba1bdcf449be5598a34d33。

确认继承 hard CPU12 与原 parser CPU25 冲突；原 hard FSIZE2MiB 同样不能承接 parser 64MiB。实际错误未逐 syscall 追踪，因此不得声称已观测具体失败 syscall。v3 仅父/MCP hard CPU25、hard FSIZE64MiB，soft10/2MiB不变；NOFILE512、AS768MiB、H aggregate1.5GiB/一核、60秒内部墙钟与H75秒保持。24秒CPU与8MiB终末输出是完成验收门，不被称为后代硬聚合限额。

13工具源级正常路径预计10个串行parser；仅是静态路径预期。实际记录工具数与终态；不虚构parser计数。固定参考提交不等于实际Runtime构建证明，source_commit_attested=false保持。实际F32合同已由原v2取得并完整匹配。

三份事务/资格/native源码和20科学资格输入原字不变。保持Stage A原资格，不重跑原native/VM评估。两次本次实际HIA返回寄存器必须是正向/逆向参数的唯一来源，完整9988B的inverse和正式restore都需核对。任何pointer fallback仍是失败。全部v1/v2失败、未回答请求及原质量/NDU拒绝原因保留。

同意按该草稿仅冻结status与两个授权字段，更新最终launch所绑定的协议SHA，逐字stage/readback后执行独立v3唯一事件一次；不再等待额外确认。不得改算法、输入、资源、Runtime、配置或守卫。完整原请求、启动/终态、stdout/stderr及最终字节必须留存。
