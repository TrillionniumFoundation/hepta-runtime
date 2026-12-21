# 临时盘丢失后的证据边界

2026-12-21 10:08 EST 左右本地执行环境重连后，原 `/tmp/hepta4f65_n2_exact_head_interop_v1` 和独立审查目录均不可见。此前独立后验工具已真实正常退出，完整输出在本目录 `ORIGINAL_EXEC_TOOL_RECEIPT.json` 保留。`RECOVERED_POSTERIOR_VALUE.json` 是从该原工具 stdout JSON 恢复的内容；没有重新执行原生内核、参考点积、模型或该审查 key。

原观察为 622 个冻结文件重核、1524 个实际文件重 hash、189 个完整原生输出、1134 个完整 guarded buffer/101371984 字节、189 组 FENV 快照全部通过。原生父子实测 CPU 6.471228 秒，独立后验 CPU 2.862024761 秒。原 223 组/289 状态不安全结果保持。

上述说明证明的是丢失之前已完成的观察。当前原始 buffer 文件缺失不能由 PASS 报告替代；若找不到独立原字备份，最终交付必须明确这项保全缺口。不得从冻结 expected 重新制造或冒充实际 buffer，也不得自动重跑已消费的科学 key。作者 workspace 中原前审 2001 字节文件仍存在。
