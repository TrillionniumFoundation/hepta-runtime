# Pocket 768 — 原生代码资格 v3 唯一派发封包

## 真实前置

Root 已观察原 metadata job `1a2d0c03ddc-5600-28c` 的 authoritative succeeded / exit 0 / complete / durable / terminal-confirmed。原 RESULT 为 34,806 字节，SHA256 `5bc007b141d49c8bf67cfe513bc576a4dced87e44d42201e21ca789518cddf72`；原外层终态 1,350 字节，SHA256 `c2c094e18e8a2d459268a208284c3fd7791d2dcb0985d6a302cdf6de07af43bb`。完整 metadata 原件留在原任务私有目录，含已签发 profile artifact URI，不复制到本公开源码包。本包只保存原路径、长度与哈希，并以原 metadata 的实际成功而非构造的成功状态作为前置。

当前已经执行的工作只有源码物化与 metadata。原 v1/v2 metadata 失败保持不变。以下两个请求均未由本分支调用 H，Root 持唯一派发权。

## 两个串行请求

1. `QUALIFICATION_CONFIG_STAGE_REQUEST.json` 只验证实际 metadata 原件、外层终态、13 项科学源码和 source review，create-only 写出配置及 Root 准入文书；另写 intent、receipt。成功共四个新文件，0 SDK import / service / compile / VM / native / lease / model / training，0 supplied-source AST。20 秒 H 总墙时，内部绝对 20 秒，CPU soft/hard 15/16 秒，AS 256 MiB。原任务配置、源冻结和其他阶段原件不覆盖。任何失败保持部分原件，不自动重试。
2. Root 取回上一步真实 exit 0 和完整 receipt 后，才可发 `QUALIFICATION_PROCESS_REQUEST.json`。原已审 `sdk_supervisor.py` 完全不变：60 秒成功截止，额外 4 秒同绝对截止的清理窗口，外部 H 65 秒；CPU 45 秒 worker soft、61 秒 hard，cgroup CPU 100%、MemoryMax 1 GiB，worker RLIMIT_AS 4 GiB、owner 256 MiB soft。WNOWAIT 保留进程身份、唯一 killpg、reap、最终日志上界和末次 fsync 都由原监督器执行。

两请求使用不同的新固定 idempotency key。物化成功不自动启动资格；资格失败不自动重放或转事务。

## 固定工作和账目

本阶段只有两个原始代码 subject，使用真实普通 HIAAgentService 私有新 store：

| 项目 | 全阶段预定总数 |
|---|---:|
| Core admission 检查 | 2 |
| `emit` 编译 | 2 |
| `encoding_check` 重编译 | 2 |
| 编译入口 / 对应 linker 调用 | 4 |
| baseline/candidate VM reference case | 4 |
| baseline/candidate target native call | 4 |
| 新私有槽 adoption（各 generation 0→1） | 2 |
| 真实 SDK lease acquire | 2 |
| 真实 SDK lease release | 2 |
| 参数编辑 / 事务调用 | 0 |
| 训练 / 新模型 forward / holdout / WATCH 行读取 | 0 |

page subject 消费已经保存的原 child A 的 768 个字、空 edit 列表，实测原生 copy 到 3,072 字节输出并核 SHA；transition subject 只跑固定六整数的状态转换。每 subject baseline 与 candidate 指向同一真实 native artifact，故预期 outcome 为 unchanged，不以延迟噪声作为质量增益。warmup 0、repetition 1。原服务 discovery 可能进行内置 Core parse/verify，不能把全部解析工作说成 0。

## 准入边界

固定 source freeze `d78b4bca455b96757c2a0ec9d9be386c156dc7a0c942c00755e07f0784bb9424`，独立源码审查 `8b34e232163c7ec78b81ad7f686c37db1b5ca5f19b6cd6b7913250e8956e0ed5`，原 compiler 492 绑定不改；426 字节原 pyproject marker 与 198 项资源由已审 supplement 精确绑定。新 metadata 的真实 profile/implementation/linker 原字身份必须在资格实例中再次匹配，fresh store 签发的 artifact URI 分别留档，不伪造复用同一 URI。

Root 准入文书只批准本阶段最多 4 个 target native 调用，不批准后续 10 个参数事务、不授予生产采用。资格实际成功、原 SQL lease 全部 released、独立 actual review 与真实外层终态全部取得后，才可另外构造事务阶段。任何异常均保留原 journal / SQL 和 UNKNOWN 边界。

原 metadata 全文、SDK journal 与后续 store capabilities 必须留私有原件。对公开发布只作明确字段投影，不能把投影冒原字。
