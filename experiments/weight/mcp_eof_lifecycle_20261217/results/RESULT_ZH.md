# 单会话 EOF 正常退出：实际资格通过

冻结源码是 Runtime `9083713c07b3fb9dac52d0e6e858bcd717fa05cf`，协议 SHA256 为 `f1c4ddb059e743f5b9ec4fd4573c8432e57139a1f0a50676a9ec8d298f810cfb`。在已固定的 Linux MCP ELF 上只运行了一次协议。初始化后先证实进程存活，再关闭 stdin；进程实际以 0 退出，同一 stdout reader 已结束并精确 join。外层持久 job 也取得 succeeded、exit 0、完整且持久的输出和已确认的终态，因此控制器接受条件成立。

## 实际测量

| 项目 | 观察结果 |
|---|---|
| 单次资格 job | `1a2876f8196-774e-436e` |
| 原请求 digest | `ea3b4c58d4cb9c3365aeb73b8ee4d648e48ff3e08cea57909182601cbd1f9ff5` |
| 已初始化会话 / initialize / initialized 通知 / close | 1 / 1 / 1 / 1 |
| close 耗时 | 0.00916120084002614 秒 |
| 整个探针记录耗时 | 1.969158863183111 秒 |
| MCP 进程返回码 | 0 |
| reader join / stdin closed | true / true |
| 信号 fallback | false |
| 新 tool / Actor / HIA compile / HIA native 调用 | 0 / 0 / 0 / 0 |
| 新质量样本 / 世界 / 统计槽 | 0 / 0 / 0 |
| 模型准入 / 生产安装 | false / false |

执行 ELF 为 91,457,064 字节，SHA256 `8d5c471ab81d0336337e0ade23628a1b90f4dc5721a6b3d45210ba27ce149ae2`。复制后的实际执行文件在运行前后核验同一身份。before-close 记录了存活进程、打开的 stdin 和活跃 reader；after-close 记录了实际返回码 0、同一个 reader 已退出、stdin/stdout/stderr log 已关闭。

原客户端的 initialize 请求携带 2026-07-28；服务端实际解码回应的 protocolVersion 为 **2025-11-25**，serverInfo 为 rmcp 3.9.0。此次保全范围是 **decoded initialize response**，没有保存原始 stdout 字节流，不能声称线协议原字节审计。

## 解决的原因与范围

原研究客户端 `close()` 从 terminate 开始，始终没有关闭 stdin；此前 20-call 的七个会话和 6-call 运输的一个会话最终都是 -9。这八条原始失败不被覆盖。新研究客户端先关闭自己拥有的 stdin，再等待同一子进程自然退出，保存并 join 自己创建的 reader；不把 terminate/kill 清理算作 graceful exit。

本次只证实这个固定二进制和隔离配置下的 **正常 EOF-first 生命周期**。服务端源代码没有被这次修复更改；如果外部 writer 保持 stdin 打开，单独 SIGTERM 的完整退出语义仍未在本协议验证。也没有重跑全部 20-call 或 6-call，更没有推断全部 feature/full-suite CI 通过。

## 资源与证据

协议使用 GNU timeout 45 秒、TERM 后 2 秒 KILL 宽限和 h 的 60 秒外层约束；任何超时、信号退出、丢失结果、未知或非零控制器终态都判失败。实际没有触发它们。Python 是 `/usr/bin/python3.12`，SHA256 `665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a`。GNU timeout 的实际 SHA256 为 `12690a043dfd555a6c14ccc1564f5649c18f1762c0d6ff66729948130898ec52`；该 timeout 身份是运行时观察，不冒称事前预固定。

原上传请求先发生传输超时；随后沿完全相同 key/digest 对账得 job `1a28751987f-774e-42e0`，reused=true、retried_launch=false，实际 exit 0，并逐字核对八份已 Git 冻结源码。没有用另一个 key 重放不明历史。

`observed/` 保存九个实际源文件的原文本。原 `RESULT.json` 的状态字段仍为 `PASS_PROVISIONAL_CONTROLLER_REQUIRED`，没有事后改写；`CONTROLLER_ACCEPTANCE.json` 另行记录随后取得的权威终态条件。九份观察文件均按远端返回 SHA256 和长度复核，12 条事件与单会话调用数一致，保存结果与外层 stdout 的解码 JSON 相等。证据清单不把自身纳入哈希闭包。

## 控制器元数据精度修正

初版派生 controller 的 request_fingerprint 经过 JavaScript Number 解析，超过安全整数范围而被舍入。现已从原 tool text 逐字提取十进制字符串 `16878167972912012339`，并额外保全 `ORIGINAL_LAUNCH_RECEIPT.json` 原工具文本；派生 controller 明确不是整段原字节拷贝。执行身份仍由精确的 job_id 与 request_digest 字符串绑定。这是已保存元数据的修正，未更改九个 observed 文件，未重跑任何会话。
