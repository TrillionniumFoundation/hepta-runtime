# HIA 本地 MCP 上手包

使用可信 Linux x86-64 私有目录、4 KiB 页、Python 3.12 和 libseccomp.so.2。普通用户只需可执行的私有目录。安装后用本目录的绝对路径替代示例中的 LIVE。不要修改权限或让不受信任的进程写入安装目录。先通过可信渠道确认归档摘要，解压后再核对文件。

~~~sh
(cd "$LIVE" && sha256sum --strict --quiet -c SHA256SUMS)
python3 -IBS "$LIVE/agent.py" guide
python3 -IBS "$LIVE/agent.py" opcode int.add.wrap
~~~

MCP 宿主以 `python3 -IBS /绝对路径/server.py` 启动一个标准输入输出会话。不要传服务路径以外的额外参数。每个请求只提供原文或下表列出的字段。工具不会读取客户端指定的文件、执行用户程序、访问设备或提供发布能力。

| 工具 | 请求和用途 |
| --- | --- |
| hia_local_describe | 空对象。查看配置、组件身份、输入上限和分页要求。 |
| hia_local_guide | 空对象。返回可编辑示例、v2 写法和可查询的操作码。 |
| hia_local_opcode | 传 word，查看操作数、结果、效果与陷阱。 |
| hia_local_diagnose | 传 source。查看 accepted。拒绝时读取原文定位、建议和经过 Core 验证的候选。 |
| hia_local_explain | 传 source，可附 function 和从 1 开始的 at 行号。查看作用域、签名、类型和效果。 |
| hia_local_format | 传 source。规范化为 v2，复核相同 Core 和幂等性。 |
| hia_local_assemble | 传 mode 和 source，显式导出包装模式另传 exports 和 max_bytes_per_buffer。仅成功提交可产生回执。 |
| hia_local_read | 传 generation、整件 sha256、area 和 offset，按页取回 artifact 或 text。 |

教学端只解释已有宿主验证器认识的标准 HIA。诊断请求成功仅代表获得结果，仍须检查 accepted。改错前核对 source_sha256 和候选的 expected，按 UTF-8 原文字节位置 [byte_start,byte_end) 替换。复核候选的新摘要与语义，自行决定是否采纳。服务不会自动采纳候选，也不会自动把格式化结果用于发码。

## 从示例开始

~~~sh
python3 -IBS "$LIVE/agent.py" guide | python3 -c 'import json,sys; sys.stdout.write(json.load(sys.stdin)["example"])' > source.hepta
python3 -IBS "$LIVE/agent.py" diagnose < source.hepta
python3 -IBS "$LIVE/agent.py" explain --at 6 < source.hepta
python3 -IBS "$LIVE/agent.py" format --text < source.hepta > reviewed.hepta
python3 -IBS "$LIVE/agent.py" assemble --mode elf < reviewed.hepta
python3 -IBS "$LIVE/agent.py" assemble --mode elf --area artifact < reviewed.hepta > example.o
~~~

请在独立工作目录运行上述示例。命令行演示每次建立独立的 MCP 会话。需要连续调用及回读时使用相同的 MCP 会话。agent.py 只展示三种入口。继承的其他模式可用原 client.py 或标准 MCP 客户端。提交 source 时不加二进制前缀，服务只按 mode 组帧。

- `elf` 适用于主线文本生成可重定位对象。
- `HBW1` 适用于 Core v8 的 1 或 2 个单块纯函数。每个函数接收 1 至 128 个 u32 参数，返回一个 u32，源文件须显式声明所有导出并保持声明次序。
- `HBF1` 仅适用于 fp64_words_research.v1 的受限 HIA v1 原文，教学端不处理该方言。

普通与研究入口不会相互试编。正文加请求头至多 1 MiB，JSON 模式至多 256 KiB。成功后从 offset 0 开始请求 4096 字节或更短的末页。核对页、区域和整件 SHA-256。下一页读取 next_offset，遇到 null 结束。任何一次发码尝试均使旧回执作废，失败也不保留旧产物。教学操作不改动发码缓存。只在本地可信会话中使用，避免将敏感源码写入客户端记录。
