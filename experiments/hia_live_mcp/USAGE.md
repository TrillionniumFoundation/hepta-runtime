# 用实际源码验证 Agent 的候选方案

适用于 Linux x86-64，4 KiB 页。使用可信的私有可执行目录、Python 3、libseccomp.so.2。要对新方案现场求证，指定已安装 z3-solver 的可信 Python 解释器，例如个人虚拟环境里的 python。以下用 Z 表示该解释器的绝对路径。归档中不含 Z3。核对可信渠道提供的归档摘要后解压，在本目录执行。

~~~bash
set -euo pipefail
umask 077
sha256sum -c --strict --quiet SHA256SUMS
"$Z" -IBS client.py describe
"$Z" -IBS client.py demo
"$Z" -IBS client.py spec --term int.add.wrap
"$Z" -IBS client.py near --term int.add.warp
"$Z" -IBS client.py verify <example.json
W=$(mktemp -d)
"$Z" -IBS client.py verify --area artifact <example.json >"$W/selected.o"
file "$W/selected.o"
~~~

将 MCP 客户端的 stdio 命令设为 Z 所指的解释器，参数依次用 -IBS 和本包 server.py 的绝对路径。通过 tools/list 获取机器可读参数。提供六个入口。

- hia_cross_describe 返回当前目标、操作边界和可复制的请求。hia_cross_lookup 支持 help、demo、find、spec、near。
- hia_cross_assemble 按明确选择的 flow、buffer、mutable 或 rollback 输出指定目标的对象。
- hia_cross_plan 对照固定的离线证明账本。hia_cross_verify_proposal 接受新方案，独立比较原始 HIA 的 Core、寄存器方案、普通发码及候选发码的返回值。
- hia_cross_read 用 generation、sha256、area 和 offset 分页回读最新对象或其代码。新组装或验证请求使旧票据失效。读取单页后还要核对完整对象身份。随附客户端自动执行这些检查。

## 第一次改写

[example.json](example.json) 计算 3a+b，按 32 位无符号整数回绕。源码里的乘法可以由 Agent 显式展开成加法。寄存器方案首行是 HIAREG01、十进制参数个数和导出名，单个空格分隔。后续逐行使用 lit、mov、inv、add、sub、mul、xor、ior、and、cmp、ceq、cne、clt、cle、cgt、cge，最后单独一行 ret。每行以 LF 结束。先写目的寄存器，再写源寄存器。lit 的值是八位小写十六进制数。r1 至 r6 按序传参，r0 是返回值。只能读取已初始化的值。r7 和 r8 可用于临时值。

把提案最后的 add r0 r2 改成 sub r0 r2 再试。返回 different_return 时查看 witness。该例中 observed 是原始 Core 的返回，expected 是提案的返回。用 u32_arguments 对两式分别求值，修正后重新提交。

~~~bash
sed 's/add r0 r2/sub r0 r2/' example.json | "$Z" -IBS client.py verify
"$Z" -IBS client.py verify <example.json
~~~

## 选择条件

- 只支持 1–6 个 u32 形参、无效果、单个 u32 返回值的单个导出函数。目标为 x86_64-unknown-linux-gnu、aarch64-unknown-linux-gnu、x86_64-pc-windows-msvc。原文最多 65,536 字节，方案最多 4,096 字节和 128 条操作。更复杂的控制流或未建模指令可能无法求证。
- objective 设为 baseline 时始终保留普通发码。设为 text_bytes 时，必须证明模型中的返回值等价，且代码段至少缩小 minimum_saving 字节，才会返回候选。Replace 只表示本次回读的对象。没有测速、部署、覆盖文件或执行应用。需要知道选中了哪个方案时，直接看同一请求的 decision 与 sha256。两次 CLI 调用各自独立验证。
- 不等价、求证超时、无法证明或缺少求解器时保留成功发码的原件。输入、接口、结构回执或工具身份不符合要求时可能拒绝整个请求，不产生新票据。使用前检查退出状态及返回值。
- MCP 父进程以 -IBS 运行。单次证明子进程使用同一解释器与 -IB，读取其受信任的 Z3 安装。每次至多 12 秒 CPU、18 秒墙钟、768 MiB 地址空间。求解器和指令模型属于信任基础。未证明栈映射、加载环境或任意应用的安全性。
