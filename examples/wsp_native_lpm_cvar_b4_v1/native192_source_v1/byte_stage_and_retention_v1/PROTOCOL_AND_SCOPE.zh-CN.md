# B4 native192：只准备字节的 staging 与原件留存合同

## 状态与固定来源

这份增量包只准备可执行的字节搬运程序、完整 stdin 载体和请求；尚未运行 staging、Python AST、原生函数、模型、DP、solver 或新的资格测试。作者已逐段读源码，并进行了 15 项 JavaScript 文本、身份和请求嵌入检查；这不是独立审核或实际 Python 执行资格。

原科学 29 件来自 Runtime 提交 `92addd6a1ce627ba5df6c75a79b078aaf99ef38c`，包括 25 个 active source 和 4 个 workflow 文件，原 manifest blob 为 `f864fa58e39e2f0f8d121bf19c8ff97e7c92d325`。source seal 为 3429 B / `cbe78a7d19241a5207358c0b2d9282d5c20489e15942cf1c7f89adc6625c3da1`；科学协议为 8192 B / `28bc1801ed76f23b1941ae28082707385de773c72b0910385a7eb546e0ae7bf1`；原 scientific request 为 774 B / `6fd5a346e18639510ca156608c89cabf0fe07f1c24b5b0792ae8cb59100f60cb`。本包不改变其中任何字节。

新增运输文件放在独立的 `byte_stage_and_retention_v1/`，不能混入原 `source_v1/` 的精确 25 文件集合。科学仍由原 request 和原 owner 控制，固定 B4、192 次 native、0 新 forward/DP/优化/权重修改；本包不是另一个科学入口。

## 1. 完整 staging 请求

`UNEXECUTED_STAGE_REQUEST.json` 可直接解析为既有 H `process_start` 参数。它已包含 `STAGE_CREATE_ONLY.py` 的完整代码，以及 `STAGE_STDIN_PACKAGE.json` 的完整 240547 B 原文；没有运行时占位符，不需要另写脚本、不需要 shell、安装或依赖修改。

唯一 stage key 为 `wsp-b4-native192-byte-stage-20261215-5177-v1`。它使用既有 ROG CPython 3.12.16：

`/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12`

ELF 身份为 21233840 B / `869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff`。调用参数为 `-I -B -c`、原程序、stdin 的 SHA 和字节数。程序从 `sys.orig_argv` 取实际执行代码并核对其 SHA；载体包含的 29 件全部逐字校验。传入 stdin 低于 H 的 1 MiB 上限。

资源为 CPU0、1 CPU、AS 512 MiB、CPU 20 s、程序 alarm 25 s、H 40 s；单个 stage 输出不超过 1 MiB。alarm 是程序信号边界，H 是独立外层期限；不声称任意阻塞 IO 可以在信号当刻完成落盘。现成 source 不被 import、compile 或 AST parse；不会调用 ctypes、native、模型或科学 runner。

### 所有写入之前的检查

程序先核完整源码集合、source seal、原协议、绑定和原 scientific request，再核解释器字节、Linux/x86_64/little-endian、CPU0 可用性，随后读取下列现成身份：

| 原件角色 | 文件数 | 处理 |
|---|---:|---|
| Python、原 native ELF、原 ABI3 RESULT、原 78-call RESULT/COMPLETE | 5 | 原字节 SHA；只解析小型资格回执 |
| 旧 32-world private ZIP | 1 | 整 ZIP SHA、精确 192 个 regular central entries、所需 128 个成员存在 |
| 旧 public roles | 38 | 原字节 SHA |
| 已完成 B 的选定原件 | 103 | 原字节 SHA；只解析原 MANIFEST/COMPLETE 链 |
| 合计 | 147 | 62438623 个原字节参与 SHA |

ZIP 不 inflate 成员，B 的 gzip 不解压，不解码 H、checkpoint、图数组、风险分布或状态值。原 ABI3 与原 78-call 仅复用已保留资格，不执行资格。任何缺失、SHA 不符、source-generation 不匹配或路径不是原 real path 均在创建目录前失败。失败会把当前精确路径和预期身份写入原 stdout，不替代原件、不生成新图。

每个文件有同一次读取前后稳定的 dev/inode/mode/size/mtime/ctime 绑定。ZIP central-directory 检查还要求与其整档 SHA 读取版本一致。哈希总 IO 上限为 128 MiB；观察到的可用盘空间必须至少 64 MiB。这是观察门，不是对其他任务的空间保留，也不是跨越整个未来科学作业的文件锁。

### Create-only 写入和读回

只有全部检查通过，才原子创建：

`/home/qian-qi/wsp_b4_native_lpm_20261215_5177_v1`

目标必须不存在。写入使用 O_EXCL/O_NOFOLLOW、0600、文件 fsync 和父目录 fsync；新目录为 0700。写入内容为原 source 25 件、workflow 4 件，以及原 869 B binding 的一份精确 `control/ACTUAL_BINDING.json` 复制，共 30 份源码/控制原文，随后全部读取并核 SHA。保留原 `SOURCE_SEAL.json` 的精确 source 集合。

`run/` 仅建空目录；`run/owner` 与 `run/evidence` 必须仍不存在。staging 的程序、载体、147 文件 preflight、RESULT、COMPLETE 写入独立 `byte_stage_v1/`。成功状态只叫 `STAGED_BYTES_ONLY`。若创建后失败，已有字节和 FAILURE 原样保留，不删除、不覆盖、不自动换 key 重做。调用接收不明时只能观察原 job/路径。

只有 root 对实际 stage RESULT、所有 pins、权威 H 终态和目标读回审阅之后，才可按原科学请求启动唯一科学 owner；这不在本包本次准备动作中执行。

## 2. 科学终态之后的原件留存

`RETAIN_ORIGINAL_BYTES.py` 是未来运行的完整程序。请求模板不能现在提交；必须填入已经存在的原 native192 H job ID 和原始权威 terminal status 原文。允许填写的内容仅是 `RETENTION_AUTHORITY_TEMPLATE.json` 的 job/status/身份占位，以及请求中的完整 stdin 与其 SHA/字节数。程序和原 scientific request 的身份固定，不得换成另一个 job 的状态。

留存先要求原 H 终态的 `terminal_publication_confirmed/output_complete/output_durable` 全真，再要求原 owner 的相同 scientific key、source seal、binding 以及 direct child 已 reap，或明确从未尝试启动。缺失 owner、未知 child 状态、不匹配 source 时拒绝；不把一次 H 终态外推成所有进程或后代已静止。

唯一留存 key 是 `wsp-b4-native192-original-retention-20261215-5177-v1`。程序使用相同 Python、CPU0、AS 256 MiB、CPU 30 s、alarm 40 s、H 55 s。仅读取固定 root 的已知 owner 文件、固定 evidence 名称和 binding；不遍历无关目录，不读取私有输入或 checkpoint，不 import 原 scientific modules。

### 完整成功时预定文件集合

| 集合 | 件数 |
|---|---:|
| evidence 顶层 PREPARED/RESULTS/MANIFEST/COMPLETE | 4 |
| private PREPARED_CALLS | 1 |
| 192 组 private input/output/CERTIFICATE | 576 |
| 192 组 progress INTENT/RETURN/CERTIFIED | 576 |
| 原 owner 的 CLAIM/LAUNCH_INTENT/stdout/stderr/OWNER_RECEIPT/SCIENCE_READBACK | 6 |
| 原 control binding | 1 |
| 合计 | 1164 |

其中 private namespace 为 577 件；其余 public namespace 为 587 件。名称分类只描述原目录，不构成对未审阅 stdout/stderr 的公开发布许可。root 在挂公开 Git ref 前仍应审阅日志是否含非预期内容。

程序核原 COMPLETE → RESULTS/MANIFEST 链、原 manifest 的每个成员、192 次调用/90396 输出状态计数、原 source/binding、owner exit/reap 和原 SCIENCE_READBACK；不会重新计算证书或状态值。科学 measurement COMPLETE 与证书 `CERTIFIED_FIXED_LAW_B4` 或 `UNRESOLVED_NATIVE_CERTIFICATE` 分开，后者不会被改写。

原件不完整或原链校验失败时，只要原 child 已经关闭且字节读取安全，就保留失败/部分原件，明确写 `CAPTURED_FAILED_OR_PARTIAL_TERMINAL_BYTES` 和具体链错误。未知文件名、超出读取预算、路径变化或无法证明 child 关闭时停止，不能为通过而放宽目录集合。每文件上限 16 MiB、原件总字节上限 20 MiB、总文件数上限 1200。

### 新存储封套与原字节关系

输出目录 `original_retention_v1/` 必须不存在。程序只生成新的 PUBLIC_ORIGINALS.tar.xz 与 PRIVATE_ORIGINALS.tar.xz 存储封套，成员是原始文件原字节；不生成或重算科学结果。所有成员先核 SHA/版本，写入时再次核对，压缩完成后逐成员读取并核 SHA、精确成员集合，再核原件版本仍一致。每档上限 32 MiB，观察空闲空间至少 64 MiB。

档名是 create-only 最终路径；若压缩或核验失败，可能留下不完整档，必须保留且不能冒称完整。只有本次 retention 的 RESULT/COMPLETE 及权威 H 成功共同支持原件完整留存。文件 flush/fsync、目录 fsync 均显式执行；不声称 crash 期间没有其他 writer 或 namespace 替换。原科学文件、旧 archive、claim 都不修改。

## 3. 交付与验收

本增量包的每件文本均通过 immutable Git blob 持久化，并逐字读回核 SHA。root 可直接按 manifest 挂 ref；作者不更新 ref。源级检查不等于当前 host 可达、输入仍在、Python 语法执行通过或科学完成。任何实际缺口由 stage 的固定 preflight 报告；禁止用重训练、重新 forward、重新 DP 或重建 image 代替原件。

后续实际记录必须保留三层状态：运输与原件链、192-call 测量完成性、固定 law 目标/尾部证书结论。任何一层不能借用另一层的成功改写。
