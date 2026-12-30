# hepta-runtime 本地 HIA 教学与直出 MCP

该实验在原有本地发码桥上增加五个只读教学工具和两个显式发码配置。服务和测试使用真实的本地 MCP stdio 连接。普通入口仍可显式选择原桥的 10 个模式，另加 HBW1、HBF1。只接受文字输入。服务不会调用客户端传来的文件名、工具路径或命令，也不运行用户程序。

[上手说明](USAGE.md) 包含 Agent 的发现、诊断、选路和分页方法。安装后 `agent.py` 支持命令行交互，MCP 宿主直接启动 `server.py` 即可。没有注册生产 Runtime 工具，也没有设备配对、LAN 服务或远程部署。

## 本地复建

需要可信的 Linux x86-64、4 KiB 页、Python 3.12、libseccomp.so.2 和当前用户私有可执行目录。安装时还要 GNU patch。归档使用 Bash、GNU tar、coreutils、find、xargs 和 xz。准备以下已有材料。

- D 为本目录，BRIDGE 指向原 [hia_local_bridge](../hia_local_bridge)。
- HEPTA 是包含 hepta、tools 和 experiments/hia_agent_teach 的 Hepta 源码根。教学侧的 26 个文件由 [teach.sha256](teach.sha256) 固定。
- DISPATCH 是 Hepta 的 hia-dispatch 静态 ELF，SHA-256 为 `157b4221e22b411d0df81b7f4ab3eddfadf8fad10c9379257bdabfd001b5493e`。
- RUNTIME 是含三个测试样本的 hepta-runtime 源码根。仅 [verify.py](verify.py) 使用这些样本。

~~~sh
set -euo pipefail
umask 077
W=$(mktemp -d)
python3 -IBS "$D/install.py" --root "$HEPTA" --bridge "$BRIDGE" \
    --assembler "$DISPATCH" --out "$W/live" > "$W/mcp.json"
python3 -IBS "$W/live/agent.py" guide
python3 -IBS "$D/verify.py" "$W/live" "$RUNTIME" > "$W/observed.json"
cmp "$D/results.json" "$W/observed.json"
bash "$D/kit.sh" "$HEPTA" "$BRIDGE" "$DISPATCH" "$W/kit"
~~~

[install.py](install.py) 仅供本地操作者使用。校验固定的桥接源码、补丁、转接结果、教学源码、Hepta 传输模块、发码限制模块和原生工具。完成私有暂存和启动检查后把目录安装到全新路径。输出的配置含本机绝对路径，迁移后须按新路径配置。归档不含部署配置、用户输入或模型数据，可以直接解压后使用。

| 资料 | SHA-256 |
| --- | --- |
| hia-teach-mcp-linux-x86_64.tar.xz，431,288 字节 | `554a8a839c8577c4e587514c7bfd6abf7d94aec64038481eab48fb346dd4299a` |
| 安装后的 server.py | `3035a50b52bff9ca6677fb05d617f9678e85270e0935116c6bd9d74911358932` |
| 教学文件清单 | `f6feb63c45dd73710841e3bff42a7e17e40c535c1607cd0af1e834a2ca6e1a62` |
| [复验回执](results.json) | `dc6a6ec6013dd48d2633db00a0e783e38207039312f61daaeeac9959fe86fea5` |

## 真实会话

复验用既有 MCPStdio 客户端启动私有服务。发现八个工具，按上下文构造 96 路 u32 环绕求和。经过 Agent 审阅的客户端修复步骤固定了原文摘要、UTF-8 字节位置、预期操作码、替换及新摘要。服务不会把诊断提示直接当作授权。

1. 调用 guide 和 opcode 确认环绕加法的类型、语义和效果。普通路径先编译教学示例。
2. 对含 CRLF 的初稿请求 diagnose。第 54 行返回 E_HIA_OPCODE，建议在 UTF-8 字节 [5156,5168) 将 int.add.warp 改为 int.add.wrap。此时仍能回读上一件完整对象。
3. 客户端核对并应用这一个指定替换。explain 检查两个 u32 操作数和空效果。format 返回 v2 原文，Core 相同且再次格式化稳定。
4. 96 项示例在普通模式拒绝，显式 HBW1 下修复后的原文和 v2 均产生相同的 4,888 字节对象，代码区 4,254 字节。每次分别读回两页完整文件和两页代码。
5. 再显式编译真实的 admission_gate、selector 与 residual85，与独立发码器逐件核对。错误模式和普通模式均拒绝这些输入。共核验六件对象及对应代码区，含一次教学后的再读取，共 41 页。23 个负例还覆盖错误路径参数、无效模式、过期票据、预封装请求和失败后缓存作废。

两次独立安装制包的压缩字节相同。移至新目录后重新核对清单并重放完整会话，结果与 [results.json](results.json) 相同。另用既有客户端对 partial_record 样本检查 nominal-core 与 nominal-elf，均返回成功。

## 信任边界

- [server.py.patch](server.py.patch) 复用原桥的 JSON-RPC 校验、明确的请求组帧、原生进程限制、对象结构读回、单件缓存和分页机制。[client.py.patch](client.py.patch) 保留原有请求关联与整件、区域、页摘要复核。HBW1 和 HBF1 由 mode 选择，服务自行添加帧头，不允许将自举流透传给发码器。HBW1 需要源内显式导出，不接受客户端另传导出包装。
- [tutorial.py](tutorial.py) 使用固定脚本和受约束参数启动隔离模式 Python。源码只走 stdin。每次教学重新验证固定清单，工作进程受 CPU、地址空间、栈、文件大小和时间限制。Python 教学工作进程需要读取标准库和已验证模块，未使用原生发码器的系统调用过滤器。部署须信任操作系统、解释器与私有安装目录，不支持不可信并发写入或多租户隔离。
- 教学工具以宿主标准 HIA Core 验证为依据。研究方言 HBF1 通过原生汇编器直接处理。教学结果不会作为自动执行或部署的许可。字节摘要能核对身份和传输完整性，不能保证运行安全、性能或作者意图。测试没有调用模型 API 或执行生成对象。
