# MCP 单会话正常 EOF 退出探针

**当前状态：源码和协议候选仅供 review；尚未启动远端进程，尚无退出资格结果。**

本组件只检查已固定 Runtime ELF 的 stdio 初始化与正常 EOF 关闭，不调用任何工具或模型。原 20-call 七个会话和最新六调用运输一个会话的 exit=-9 记录继续保留，不能用未来的正常退出覆盖历史失败。

## 固定输入与改动

- Runtime 原件：SHA256 `8d5c471ab81d0336337e0ade23628a1b90f4dc5721a6b3d45210ba27ce149ae2`，91457064 字节。来源为研究路由 Rust 冻结 `d33da477d947d5189f77de1e7fd849eeaa11b234`；完整 660 文件源闭包身份见 UPSTREAM_BINDING.json。
- 客户端：此前 root 已审过的 EOF-first 版本，SHA256 `5c0dd909b9cd0f214387725294150d93496e79d790f6f72dfe9a889dcdfd5351`。只保存 exact reader、关闭 stdin、wait 10 秒、join 2 秒并记录真实退出码；没有 terminate/kill 回退。
- 隔离配置：状态目录和 workspace 仅在本研究目录内；fixture host 不允许执行或写入；不配置 HIA owner。没有修改原线上配置。
- 运行根：`/home/qian-qi/.local/state/hepta-research/wsp2a7-mcp-eof-lifecycle-20261217-v1`。源码和配置 SHA、唯一一次预算及完整启动参数均写入 PROTOCOL_FOR_REVIEW.json 和 EXECUTION_FOR_REVIEW.json。后者尚未 dispatch。

探针只包装观测事件和失败保全，复用原客户端的请求与关闭实现。单个 Runtime 子进程由原 pin_binary() 复制成此次运行专属的 0500 文件，执行前后检查 SHA 和文件身份。原 ELF 也在前后检查。

## 唯一预声明流程

1. 只读复核协议、四个 source/config pin、Python、ELF，以及外层 timeout 的真实 PID、PGID、exe 和完整 argv。
2. 初始化一个 stdio 会话，发送一个 initialize 请求和一个 initialized 通知。
3. 记录关闭前 child.poll()==None、stdin 尚开、exact reader 存活，且子进程与探针同属 timeout 的独立进程组。
4. 执行一次 EOF-first close。要求真实 returncode=0、stdin 关闭、exact reader 已 join、没有信号回退。
5. 复核二进制原件和执行副本，并保存结果。外层 authoritative terminal 必须完整确认 exit=0，才能与 RESULT 的局部成功相合。

工具、Actor、新世界、质量样本、统计槽位、HIA 编译与 HIA 原生调用均为 0。没有重复 20-call 或六调用运输，也不进行打开 stdin 时的 SIGTERM 对照。

## 记录范围

INITIALIZE_DECODED.json 保存原请求解析器返回的解码 initialize result，并注明 id 已由原客户端匹配。**它不是原 stdout 字节或完整 wire transcript。** EVENTS.jsonl 逐步 fsync，保存阶段、解码后的发出消息和真实关闭事实。MCP.stderr 是子进程直接写入继承描述符的 stderr 文件。BEFORE_CLOSE、CLOSE_RESULT、ACTUAL_PROFILE、EXECUTED_BINARY 和 RESULT 分别保存相应实际观察。

没有声称捕获被原客户端忽略的通知或原 stdout 的空白、字节编码和 JSON 文本形式。所有时间都来自 monotonic 计时；原 stdout 丢失的信息不能从 decoded result 反推。

## 时限与失败保全

外层使用已有 GNU timeout，45 秒后 TERM，随后 2 秒 KILL 宽限；不使用 foreground 或 preserve-status。probe 不创建 session/group、不安装信号 handler、不改 affinity 或 resource limit。正常 Popen 继承外层组，运行前后记录相关进程身份。

客户端的 10+2 秒只约束 stdin.close() 返回后的 wait/join，整体运行由外层覆盖。若关闭失败但 Runtime 仍活着，探针先落盘 FAIL，再在既有 timeout 监督下等待该子进程；不能先退出让 timeout 停止监督一个仍存活的后代。任何早先失败都不会被随后成功清理改为 PASS。

外层任何非零退出、timeout、信号结束、缺 RESULT、证据不完整或 unknown terminal 均为 FAIL/未完成，不能算正常关闭。137 本身不能区分收到 KILL 的进程，也不能证明全部清理完成。已有 h owner 的 60 秒控制时限是额外边界。

timeout 操作系统文件此前没有可用 SHA 观察，因此协议如实冻结路径、完整命令和所需组语义，执行前记录其实际 SHA/stat；没有伪造它是预先 pin 的字节。Python 和 Runtime 则有既存 SHA，执行前必须匹配。代码与协议可先审；远端仍须按 root 协调的单通道窗口准备和执行。

## 已做与未做的验证

本地对四个 source/config 文件进行了实际磁盘 SHA/长度复核；两个 Python 文件只经 ast.parse 检查，并静态确认没有 terminate、kill、killpg、setsid、setpgid、setrlimit、sched_setaffinity 或 signal 调用。没有导入探针或客户端、没有启动 MCP、没有 HIA 编译/执行、没有 desktop 请求。这个静态检查不能代替实际一次关闭验证。

## 机制与未闭合边界

Tokio 1.53.3 官方文档说明 stdin 使用单独阻塞读取线程，该读取不可取消，可能阻塞运行时退出。这支持此前源码提出的机制假设，尚不是本二进制的运行证据：[Tokio stdin](https://docs.rs/tokio/1.53.3/tokio/io/fn.stdin.html)。

GNU 官方手册定义 timeout 的进程组/foreground 行为，以及 124、137 等退出码的限制：[进程组及参数](https://www.gnu.org/s/coreutils/manual/coreutils.pdf#page=241)、[退出状态](https://www.gnu.org/s/coreutils/manual/coreutils.pdf#page=242)。

即使本次未来通过，只能闭合“测试客户端发送 EOF 后正常退出”的边界。服务端单独 SIGTERM 且 stdin writer 仍打开的语义、全 dev/release gate、模型质量及准入均不因此通过。原 HIA reachability 的未知 guard-binding 历史和 fence 超时也没有被本组件改写。
