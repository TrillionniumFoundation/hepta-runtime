# Qualification v3 失败：一次只读诊断和最小插桩候选

原 job `1a2d0c410c2-5600-2dd` 保持 failed，worker −24（SIGXCPU）。Root 已读原 66,731 字节 SDK journal（SHA f985914a986119b0176dbf019b38a3681211a44ddd81acc655073feac73185c9）：12 对已持久化 INTENT/RETURN，随后只有 hia_evaluate INTENT。没有 adopt 或 acquire 事件。外层 1,232 字节 SHA a2dc148c0905d29e80944c6bf28bc59503e7c96540376d2be32dc8925a866b82 已记录 WNOWAIT/reaped。以上只说明已观测边界，不将未返回的 evaluate 当作没有 native 调用。

## 原源码确立的顺序

固定 Hepta commit 329f2fa161091262ae6f24bff91256a66047e4f5：

- `hepta/hia_agent_service.py` Git blob b08b506ba8ddb2cdadba24597d446c55dcb52e9f 的 `_hia_evaluate`：第 2900–2914 行先依次调用 baseline、candidate 的 `run_reference_batch`；第 2948 行才取得 native budget claim；第 2950–2998 行按 baseline、candidate 执行 native 并 complete claim；第 3021 行才持久化 measurements。
- `hepta/hia_agent_runner.py` Git blob c9baec938d93ff7408229f31eb7288cfac1a036f，22,432 字节/SHA 9fed1cd0b443723cf4dd9de28c966ed04929180b665d0abe343a814fdb2d5091：第 259–263 行的 reference 只是把模式设为 reference，再走同一受限 disposable runner。第 137 行 Popen，子进程以原 worker PID 为明确父身份；`_child_setup` 安装 parent-death SIGKILL 并复核 PPID。VM 子进程并不继承父 Python sys.setprofile 状态。
- `hepta/hia_execution_budget.py` Git blob 55ac17d65078d0f8b5dd2def50cfa79f90822134，3,051 字节/SHA c80e104b6b45dff989ba13c1ac523c0c780de7d23ce32e28c199cf627adf8ae4：普通 claim 先提交 SQL owner，再调用 runner；complete 才写 used_native_ns 并清 owner。既有 uncertain owner 不得清除或复用。

源码顺序可说明 native 位于两个 reference 之后。它不能仅从最后一个上层 intent 推断历史已完成多少 reference/native。临时返回值在 measurements 持久化前可能全部丢失。当前 proposed 诊断不会自动把 NULL owner 或不存在的报告当历史终态证据。

## 诊断脚本

`inspect_failed_qualification_saved_only.py` 严格只读原 journal、outer、PROCESS_STARTED、DISPATCH_INTENT、四份原 SDK 源、原 state.sqlite3 及 WAL/SHM。先复制原 SQLite 字节到独立目录，再**只对私有副本**使用 sqlite3 mode=ro 查询 requests/costs/contexts/execution_budgets/slots/versions/leases/artifacts。不会让 SQLite 打开原 DB，不 checkpoint 或恢复原 WAL。副本可能创建自己的 SHM，这与原件写入分别记账；不使用会忽略 WAL 的 immutable=1。

原件读取前后核 stat 与 SHA；这是稳定字节观察，不声称对任意并发写者取得全局原子快照。若原件变化或 SQLite 行数超界就失败并保留现有诊断原件。

若已有 measurements/evaluation-receipt/cost-ledger，仅检查其已保存 JSON，不重新生成它们。所有 capability 引用与 SQL 完整内容都保存在新目录的 `DIAGNOSTIC_RESULT.private.json`，stdout 只打印其路径/长度/SHA。

进程观察限当前有效 UID，最多 4096 个 /proc 条目；只保留原记录 owner/worker PID，以及命令行精确匹配 `-m hepta.hia_agent_runner <old-worker-pid>` 的 runner。不会 kill、retire、restart、exec、connect，也不会扫描 /tmp 或其他模型目录。PID 不含历史 starttime 时不据其存在宣称同一个历史进程；没有匹配也不是历史完成证明。nondumpable/权限拒绝如实保留。

内部绝对 15 秒、CPU 10/11 秒、AS 256 MiB，H 包络 20 秒；固定 create-only 新目录 `wsp-pocket768-sdk-qualification-v3-diagnostic-once`，新唯一诊断 key。只读失败不自动重试。原 SDK、编译器、VM、native、model、训练、lease 调用全部 0。本分支仅保存源码/请求，Root 独占实际派发。

## 全局 profile 的最小修正候选

原 `Boundary.profile` 对每个 Python call 都构造 filename Path，并为两次比较各拼接两级 Path。无关函数也支付这五次源表达式路径构造开销。建议仅将以下过滤移到路径构造之前：

```python
fn = frame.f_code.co_name
if fn not in ("_compile", "run_native_batch"):
    return
file = Path(frame.f_code.co_filename)
```

非 call 事件仍立即返回；非这两个名称的原分支不可能增计数或触发 cap；两个目标名称的原路径比较、分类和断言保持逐字。因此对目标账与准入门源级等价。它不是现场性能测量，也未证明是本次唯一瓶颈。当前只提供 proposed patch，不更改 v3 源、预算、request 或 SQL。任何下一版本仍须独立 freeze/准入；45 秒 CPU / 60 秒成功墙时不自动提高。
