# HIA 本地跨目标 MCP

使用 Linux x86-64、4 KiB 页、Python 3.12、libseccomp.so.2。解压到可信私有可执行目录，核对发布摘要及目录清单。无需长驻 Runtime、网络或模型 API。服务器不写入应用、不执行汇编产物、不连接设备。Agent 可读取语法、给出精确源码，并选择目标、显式寄存器方案和最低代码体积收益。

## 一次完整调用

~~~bash
set -euo pipefail
umask 077
sha256sum --strict --quiet -c SHA256SUMS
W=$(mktemp -d)
python3.12 -IBS client.py describe >"$W/contract.json"
python3.12 -IBS client.py near --term int.add.warp
python3.12 -IBS client.py spec --term int.add.wrap
python3.12 -IBS client.py demo >"$W/step.hepta"
python3.12 -IBS client.py assemble --mode flow --target arm64-apple-macos13 \
    --area artifact <"$W/step.hepta" >"$W/step.o"
python3.12 -IBS -c 'import json,sys;sys.stdout.write(json.load(sys.stdin)["plan_example"]["source"])' \
    <"$W/contract.json" >"$W/saturate.hepta"
python3.12 -IBS client.py plan --target x86_64-pc-windows-msvc \
    --objective text_bytes --minimum-saving 1 <"$W/saturate.hepta"
~~~

## 接入 MCP 宿主

在当前目录执行以下命令生成与安装路径对应的 stdio 配置。移动目录后重新生成。不要向服务器提供远程路径、命令行或模型可修改的可执行文件。

~~~bash
python3.12 -IBS - <<'PY'
import json, pathlib, sys
args = ["-IBS", str(pathlib.Path("server.py").resolve(strict=True))]
print(json.dumps({"mcpServers":{"hia-cross":{"command":sys.executable,"args":args}}}, indent=2))
PY
~~~

先 initialize，发送 notifications/initialized，再用 tools/list 取得参数模式。每个连接为一个顺序会话。

| 工具 | 调用方式 |
| --- | --- |
| hia_cross_describe | 无参数。先读 catalog、modes、example 和 plan_example |
| hia_cross_lookup | query 为 help 或 demo 时不传 term。spec、find 和 near 分别查操作契约、前缀与近似拼写 |
| hia_cross_assemble | 传 source、target、mode。flow、buffer、mutable、rollback 分别处理 u32、只读切片和两种不同的可写语义 |
| hia_cross_plan | 传 source、target、objective、minimum_saving。可传原样的 HIAREG01 proposal。仅限三个寄存器后端 |
| hia_cross_read | 指定 generation、完整对象 sha256、area 和 offset。每次最多 4096 字节。以 next_offset 继续，直至 null |

每次发码或选码尝试都会撤销此前的页票据。lookup 和 describe 不消耗票据。每件对象先取 artifact，再取 text，核对各页、完整区域及 text 在 artifact 中的位置。客户端已经实现这一检查。

## 选择和限制

默认客户端以 baseline 保留原件。text_bytes 按整段代码字节数衡量收益。只有已登记的源文、方案、目标和原件、候选都精确匹配才可能选择候选。Linux 两个架构另要求 HIA 结构检查器回执，Windows 使用固定的离线对象记录。账本包含 33 个函数在三种目标下的 u32 返回值检查，其中 19 个源自寄存器计划，14 个取自已有 flow 样本。解包运行时无需 Z3。未登记的方案不交给执行器，也不会自动覆盖源文件。

最小代码体积不意味着最短耗时。平台适配、链接、ABI、有效内存与调用者行为均有额外条件。rollback 会影响陷阱前可见的写入，并需要额外栈空间。它没有并发原子提交保证。服务只适用于独占安装和可信传输边界。遇到非零状态、拒绝、回执不一致、连接中断或目标不匹配，丢弃本轮结果，保留调用方的原始对象。
