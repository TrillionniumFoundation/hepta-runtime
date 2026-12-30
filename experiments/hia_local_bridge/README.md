# HIA 自举汇编器的本地 MCP 入口

把新版 HIA 自举程序接到标准输入输出。客户端能发现工具、提交未经改写的源文本、分批取回完整对象和机器码、验证内容摘要。[server.py](server.py) 是一个实验性的 Python 标准库协议适配器。它只组装请求帧、检查结果格式、保留一个内存对象。规范化、复合类型展开、汇编和发码都由固定的 HIA ELF 完成。服务没有接入生产 Runtime 的身份、配对、审计、设备或分布式调度。

## 安装与调用

需要 Linux x86-64、4 KiB 页、libseccomp.so.2、Python 3.12 或 3.14，以及只有当前用户可写的私有可执行目录。使用可信管理员准备的固定版本和解释器。E 指向 [Hepta 574d910](https://github.com/TrillionniumFoundation/Hepta/tree/574d910) 或逐文件哈希相同的检出，D 指向本目录。A 是 hia_whitespace 实验中通过重建核对的 hia-self-whitespace，SHA-256 为 e4ff3f3972a052a4e970d83ae7d7e51a434264fa495b41531f80c828bcc5b1c9。安装时还核对 E/experiments/hia_x64_allocator/limits.py。安装器将三份文件复制到新目录，输出可供本地 MCP 客户端使用的 JSON 配置。

~~~sh
set -eu
umask 077
W=$(mktemp -d)
python3 -IBS "$D/install.py" --root "$E" --assembler "$A" --out "$W/live" > "$W/client.json"
cat "$W/client.json"
python3 -IBS "$W/live/server.py"
~~~

最后一行是 MCP 宿主使用的启动命令，会等候标准输入。迁移时整体移动 live 并更新配置中的绝对路径。运行服务不需要源码检出、Rust、Python 第三方包或网络。

[示例客户端](client.py) 复用 Hepta 原有 tools.hia_agent_native_transport.MCPStdio。每条命令自行启动一个真实服务、发现工具、验证每页和整件后退出。默认只打印回执。使用 --area artifact 或 --area text 可把经过核对的数据写到标准输出。源文件只由调用方打开，服务参数中没有文件路径。

~~~sh
python3 -IB "$D/client.py" --root "$E" --home "$W/live" --mode nominal-core \
  < "$E/examples/hia_program/partial_record.hepta"
python3 -IB "$D/client.py" --root "$E" --home "$W/live" --mode nominal-elf --area artifact \
  < "$E/examples/hia_program/partial_record.hepta" > "$W/record.o"
python3 -IB "$D/client.py" --root "$E" --home "$W/live" --mode elf --area text \
  < "$E/hepta/hia_binary64_r50_reference.hepta" > "$W/code.bin"
~~~

只需携带一个目录时使用安装器的 --with-client。它另外打包客户端和固定传输模块。移动整个目录后，无需 Hepta 检出也能从标准输入汇编。下面用一个含 CRLF 的完整示例检查安装结果。服务不加载验证客户端或输出对象。

~~~sh
python3 -IBS "$D/install.py" --root "$E" --assembler "$A" --with-client --out "$W/hia-local" > "$W/local.json"
T="$W/hia-local"
printf '%s\r\n' 'hia-asm.v1 hepta.hia.program.v8 example' 'exports(work)' \
  'fn work(x:u32) -> (u32) effects() entry(s)' 'block s(x:u32)' '  ret(x)' 'end' |
  python3 -IBS "$T/client.py" --root "$T" --home "$T" --mode elf
~~~

预期对象 SHA-256 为 0b12b4250f3ae788e2738214b68c28e9e5de17041cb9c752226ea0d29589eec9。可用 --area text 将机器码写入文件。请勿直接运行未检查的产物。

## 协议

每行一条 UTF-8 JSON-RPC 2.0 消息。客户端先 initialize、notifications/initialized，再 tools/list。支持 ping 和 tools/call。版本协商识别 2025-03-26、2025-06-18、2025-11-25。只支持一个进程一条顺序会话，没有批量 JSON-RPC 或并行调用。工具成功返回 structuredContent.status 为 ok 和对应文本 JSON。工具拒绝返回 isError 和结构化 reason，无法解析或调用不存在的工具则返回协议错误。

| 工具 | 参数与结果 |
| --- | --- |
| hia_local_describe | 空对象。返回本机程序 SHA-256、模式、字节限制、最小示例及缓存规则。 |
| hia_local_assemble | 传 mode 和 source。返回原文及完整请求帧的摘要、generation、整件 sha256、格式、各区域的偏移、字节数与摘要。每次调用先清除旧对象，失败也不保留。 |
| hia_local_read | 传原 generation、整件 sha256、area 和 offset。area 为 artifact 或可用的 text。从 0 开始，每页 4096 字节，末页可不足。data 为 Base64。核对 page_sha256 和 area_sha256 后按 next_offset 继续，直到 null。 |

| 模式 | 输入和结果 |
| --- | --- |
| elf、flat、exec-wide | v1 或 v2 原文。由源文件选择相应的 ELF 对象、平坦机器码或原生可执行输出形式，格式不符则拒绝。服务从不执行产物。 |
| bounded-flat、v6-elf | 独立的 HBR1 或 HBV1 帧。v6 的语法边界单独保留。 |
| exports、core-exports | 汇编文本或基本 Core JSON，额外传 exports 名称数组及 max_bytes_per_buffer 整数，服务构造 HBE1 头。 |
| core-elf | 含导出的基本 Core JSON，使用 HBJ1。 |
| nominal-core、nominal-elf | 复合 JSON 经 HBC0 得到规范 Core 或经 HBC1 得到 ELF 对象。 |

text 对 ELF 可重定位对象指可执行的 .text 节，对平坦机器码指其全部内容。Core JSON 和可执行 ELF 只提供 artifact。区域检查仅核对 ELF 形态和边界。没有链接外部依赖，也没有确认目标 CPU 特性或可部署性。文本总帧最多 1 MiB，JSON 总帧最多 256 KiB，二进制头和外部导出声明计入总长。传输行最多 7 MiB。结果最多 1 MiB。没有自举包、任意命令、真实设备调用、文件读写工具或失败后的隐式切换。

## 实测与复核

[单进程回放](inventory.json)通过一个真实 MCP 服务会话执行 944 次汇编或展开，读 67,059 页，共 68,006 次有编号的请求。每条汇编请求启动一次固定 HIA 进程，翻页不再发码。502 份带 CRLF 的原文和 437 份带 TAB、空行及省略末尾 LF 的变体分别吻合独立原生回放，另核对 5 份复合 Core。最大返回对象 743,133 字节。回读既检查摘要，也将独立取得的 text 与对应 artifact 区间逐字节比较。

[协议测试](controls.json)覆盖非法输入、错误模式、页码、过期标识、SHA 不符、失败后失效、1 MiB、二进制导出上限和复合程序两条路径。该脚本另依赖 jsonschema，实测使用系统 Python 3.14。回放脚本使用 E 中固定的历史清单和 WH 指向的 hia_whitespace 实验源码。

~~~sh
python3 -IB "$D/controls.py" --root "$E" --home "$W/live" | cmp - "$D/controls.json"
python3 -IB "$D/inventory.py" --root "$E" --home "$W/live" --whitespace "$WH" | cmp - "$D/inventory.json"
~~~

[可选语义复核](flow_readback.py)使用 hepta-runtime c328678 的 hia_flow_policy 和 hia_x64_policy 原解码器、Core 模型及 Z3 4.15.4。RT 指向包含两者的 experiments。ZPY 指向安装 z3-solver 的解释器。可直接传入新原文，也可重放[已有用例](flow.json)。

~~~sh
"$ZPY" -IB "$D/flow_readback.py" --root "$E" --runtime "$RT" --home "$W/live" \
  --python "$(command -v python3)" | cmp - "$D/flow.json"
"$ZPY" -IB "$D/flow_readback.py" --root "$E" --runtime "$RT" --home "$W/live" \
  --python "$(command -v python3)" --stdin < "$WH/../hia_line_endings/u32.hepta"
~~~

该客户端先取得实际机器码并检查整件与各页，再解码指定 SysV 包装及函数。对单个导出的纯 u32 函数、1 到 8 个输入、受限无环控制流，求解解码模型与宿主 Core 返回值不同是否可满足。4 个例子均不可满足，将预期最低位翻转后均可满足。循环样例明确超出范围。这个结论依赖模型、宿主前端、解码器和求解器正确，未证明任意程序的内存安全、系统调用行为或全平台语义。服务自身只回送汇编结果，语义核对必须另外运行。

固定汇编器的子进程沿用宿主的系统调用白名单、空搜索路径、128 MiB 地址空间、8 CPU 秒和 10 秒墙钟限制。Python 服务、调用方及系统库属于可信环境，不在子进程隔离范围内。私有目录需无并发写入者。未部署为多租户服务，也未将结果标记为可安全运行。
