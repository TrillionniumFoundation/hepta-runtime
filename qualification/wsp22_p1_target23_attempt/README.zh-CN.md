# P1 SSH 初始终态修复：实际 target23 资格

**结果：23/23 精确目标测试通过，原 19 门完整 CI 尚未通过。** 本目录保存一次真实 pocket4 执行的全部原件；没有重复执行测试来生成本报告。

## 实现与实际执行的对应关系

修复已发布到 [711deab7dcbec77a1a750d7b28c5b074aad649e0](https://github.com/TrillionniumFoundation/hepta-runtime/commit/711deab7dcbec77a1a750d7b28c5b074aad649e0)，父提交 `9a41e9b710b753616d2966edc8cc42b876db4561`，tree `f7d2998344340c596d44c984496e4340ee52ac50`。三个 Rust 文件与本次实际编译的字节逐项一致，见 [IMPLEMENTATION_BINDING.json](IMPLEMENTATION_BINDING.json)。源码/方案在运行前已发布为 `2d63ae3a5834bfc3dc53eaad736b1c69e4bd05d3`。

执行使用 c6 的 **754 个 Cargo 编译输入及两个新 helper，共 756 文件、17,416,700 B**；保留全部 20 个 Cargo target 路径。它不是完整 c6 Git checkout，也不是完整 711 提交的 CI。c6 到 9a41 的另外一处云路由 HTTP 诊断改动不在此次编译源域中；本报告不授予其资格。历史原件中的 c6 source_commit 和“非完整树”字段保持原样。

修复只在同一个原始 Child、原 PID/pidfd、初次 try_wait 为未退出且身份读取失败具有真正 ENOENT 类型链时，等待该 Child 的终态。继续遵守原 mutex、deadline、cancel 和 stop；不换 PID、不重新 spawn、不重新采样 proc。终态被记录为未批准身份，实际退出码仍由调用者处理。stdin 保留器避免 Tokio wait 提前移除原 stdin。13 项新增测试包含 11 个脚本 future 和两个实际 stdin 子进程；随后执行 9 项原 postspawn 测试及原父测试的全部 44 个固定情景。

## 实际命令、生命周期与资源

唯一资格 job：`1a282f5014a-774e-e67`，request digest `d36ea51d17db6980eaeb65e10deda723b1941381fc90bad805b79c1e5f40e804`。H 权威终态 succeeded、exit 0，输出完整持久化，所有后代回收，errors/finish_errors 为空，test_retries=0。结果 SHA256：`2d34b02b46692e50345fc3ad26183a1b8cadb97d2fafcabee1bfdc9370c4d8f4`（36,959 B）。

| 项目 | 实际结果 |
|---|---:|
| cargo fmt --all -- --check | 通过，1.708 s |
| cargo check --locked --all-targets --all-features | 通过，123.698 s |
| 原 profile 的 libtest 新编译 | 通过，1,017.868 s |
| 新 ELF 注册的 library 测试 | 2,827 个；仅运行固定 23 个 |
| 23 个逐一 --exact 测试 | 每项恰好 1 passed、0 failed、0 ignored |
| 原父测试的 44 情景 | 通过，30.606 s |
| owner 总时长 | 1,201.519 s |
| 初始 MemAvailable | 9,853,063,168 B |
| MemoryMax 与实测 peak | 均为 6,442,450,944 B（6 GiB） |
| memory.events.max | 1,464；确有内存回收压力 |
| oom / oom_kill / oom_group_kill | 全部 0 |

本次明确采用独立的 `pocket4-j1-memory6GiB-target23-v1` 资源合同，编译 j1、原 Cargo profile 不变、无 RUSTFLAGS/target cache 替换。27 条命令均有源码边界前后核验及逐命令 8 GiB 可用内存门；初始与持续磁盘门分别保留。不能将“无 OOM”写成“无内存压力”。新 libtest ELF 为 840,043,664 B，SHA256 `e331abf1e411436768a217cb5c665474da22ddf9b35e6a9102bc56b7ee211416`，留在原远端路径；本公开包不复制可执行文件。

父测试 stderr 的三个受控 panic 注入原样保留，分别覆盖 owner 清理锁、supervisor 锁及受控 supervisor panic。它们被原父测试正确处理；不是被隐藏的失败。2,827 是该 library ELF 的注册总数，不能拿来与原 full nextest 含 integration binaries 的 2,881 次运行作同分母比较。

## 完整公开原件与复核

[TARGET23_ORIGINALS.zip](TARGET23_ORIGINALS.zip) 为 199,826 B，SHA256 `40f5eb6c23a9c2be69ff28b593549bdb32ed14c31cec50eef09685ccb1cf2303`。四块传输各自绑定同一文件 version、chunk SHA；合并后再次核验整个 archive SHA。它包含 **113 个完整文件、1,021,934 B 解压内容**：112 个原件加原始 MANIFEST。原件包括 RESULTS/COMPLETE、control seal、27 对 STARTED/completion 命令回执、54 份完整 stdout/stderr，以及实际 inventory。所有原件也在 [originals/](originals/) 逐字展开。没有模型权重或私有训练数据。

[controls/](controls/) 提供 seal 绑定的五份执行控制源码；[evidence/](evidence/) 保留实际 H 请求、终态、单次只读导出及传输绑定。H 控制通道曾出现一次 status SSH 超时，该失败也保留，后续只读取同一作业，没有另开资格身份。

可在此目录执行：

```sh
python3 -B audit_receipts.py
```

[audit_receipts.py](audit_receipts.py) 独立核验 archive、所有原件 SHA、控制 seal、固定 23 项顺序、27 条命令及完整日志、资源与后代回收记录，并绑定三个执行源码到已发布提交；输出见 [receipt_audit.json](receipt_audit.json)。这个审核器只读既有证据，不运行 Rust 测试，不评测模型。外围 [PUBLIC_MANIFEST.json](PUBLIC_MANIFEST.json) 列出本目录所有待发布文件的 SHA256/Git blob（自身除外）。

## 仍未授予的结论

原 ai395 完整 CI 的第 7 门曾是 2,880 通过 / 1 失败 / 46 skipped，第 8–19 门未执行；该历史结果不改写。现在只闭合了这个 SSH 修复的实际有限资格与实施提交。完整 19 门需要完整 711 源码、新隔离路径 admission、原工具和资源门，并需保持平台跳过为跳过。这里没有服务安装、生产检查点编辑、交易收益或模型质量结论。
