# 六次合成宿主调用：保存原件后验

后验通过，仅支持已冻结的六次合成宿主资格，不覆盖尚未执行的真实参数四调用与 owner/MCP 链。

完整归档的 63 件文件为执行目录内 62 件加目录外 1 件 HOST_DEPLOYMENT.json；合计 1,008,312 B，压缩包 SHA `f48c433a0aaacebba6442c4741431f0b1b1cc5108b1dd8f16ee2446d2e8073cb`。本审查逐字比对解包文件与 ZIP，并核 35 个本地冻结源码/输入 pin。7 个远端宿主 pin 由先前宿主探测和此次 worker 的前后 closure 校验绑定，本后验没有再次读取远端系统库。

36 份完整 guarded 前后 buffer 共 671,872 B 均核验。输入、guard、两个拒绝调用的完整输出 sentinel 均保持；成功 box 的完整 101,312 B 输出仅归零声明的搜索计数后与原期望全同。空盒 status 8 依冻结 ABI 检查 magic/version/header 与搜索上界，不能声称任意 scratch 字也与独立全输出期望相同。两个有效 R4 调用分别满足和超出半径，status 0 与 within 谓词分别核验；未重新计算范数。

六组 before/after/restored 的三份 32 B FENV 在本次实际字节上均相同。共 2 ELF loads、6 native intents/returns、18 FENV get 和 6 FENV restore；71 条顺序事件与最终计数完全一致。父进程自然 exit 0、已回收、无超时或剩余组，worker 完整 PASS。内存对齐/地址不重叠仍属于原运行时断言；仅靠保存的字节不能独立重建旧地址。

原 wait4 子 CPU 为 0.348727 秒，worker 增量 0.294799849 秒包含其中；原父自身 CPU 未测，10 秒父 CPU 配额不是测量值。原父报告 wall 为 1.316497122 秒。独立后验 v2 另计 CPU 0.032647432 秒，0 native、ELF load、FENV、参考数学、模型或 owner/MCP 调用。

首次独立后验 v1 在清单目录范围断言失败：误把归档的 63 件全当作执行目录内文件。此前 63 件 hash 与 35 个冻结 pin 均通过，尚未检查输出 buffer。失败代码、CLAIM、工具回执与修正 diff 均保留；其 CPU 未测，工具 wall 0.128983545 秒，不能计为零。v2 只修清单范围与独立 key，未改变科学原件或重放原生调用。

最终报告 `execution_v2/INDEPENDENT_EXECUTION_REVIEW.json`，3,648 B，SHA `8c3e15e318719d6912fe73620b833b241345c4c02fcbe1f43536b701a561a038`。
