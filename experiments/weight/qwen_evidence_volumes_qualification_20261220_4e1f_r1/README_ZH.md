# Qwen 证据分卷资格完成

一次冻结事件的 10 个固定场景全部通过；collector 实际调用 9 次，0 网络、0 数值框架、0 模型调用。完整 outer launch→child exit 为 1.5342563569938648 秒，嵌套 outer/owner/worker 合计 CPU 1.541198034 秒，worker 峰值 RSS 63,348,736 字节。预算 CPU 10 秒、wall 30 秒、每进程 AS 256 MiB、单文件 FSIZE 32 MiB 均满足。

验证覆盖最大位置与累计重写区别、确定性 FFD 与超限/重名拒绝、16 个成功空卷、真实 13+12+4 MiB 跨卷完整 CRC/SHA、源变化、超大源、符号链接、明示 mock 大清单、partial 保全和 create-only。失败场景保留原源、已完成卷与 partial；未写卷是明确的未处理占位，不能冒充完成。完整逐场景输出及故障注入源留在私包。

新 pilot_owner_volumes_template.py 保留旧 R2 owner 的模型运行前缀，替换尾部收集为固定 16 PART + INDEX + OWNER + RESULT，共 19 artifacts。源码内嵌并检查此次 collector 的实际 SHA。此 template 只完成静态集成，未启动模型或 GPU；旧 4 小时 Colab 路由仍不可执行，新的硬件/时间预算须由对应独立模型协议冻结。硬 kill 后最后回执不保证完成，明确保留此限制。

原 collector 字节未作实现修改：SHA 7a13f2c8719016e79bb049d363b249430a5aea17d026a6fa7a62fa49fe804bd0。新 owner template SHA 105958c1eb8fb9bde22ab4109265b2d55b5aa20b78afb6d971e69afc0637e2d3。没有模型准确率或性能收益结论。
