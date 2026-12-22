# X230 固定 Cargo 输入：v1 真实失败与只补缺的 v2 审阅稿

当前状态：只完成源码、协议和审阅材料准备；**v2 未执行，Cargo/编译/模型为 0**。旧事件不重派、不回填成功。

## 已发生的两个事件

原输入准备 `1a29cee7918-d253-8fbc` 正式终态为 durable exit 1，未超时、未取消。原 `RESULT.json` 3,182 B / SHA `ebdf305e3803544dad6c10c0dc17a16cc2695617256c49e15a35ffd80a1debdb` 明确记录 `RuntimeError: package extent`。221 个官方下载全部完成、校验通过，共 40,799,857 B；源文件 1,137 个 / 27,382,626 B；vendor 已写 12,829 payload 文件 / 239,527,803 B，325 包完成；Cargo 为 0。终末 post-tree-fsync 成本为 CPU 53.725014 s、wall 150.439364418 s、峰值 RSS 124,612 KiB。

独立只读头部诊断 `1a29cf67efb-d253-907a` durable exit 0。它核对剩余 35 份原归档的完整压缩 SHA、1,793 个头部及已有文件的大小；没有提取、下载或执行 Cargo。CPU 0.761619 s，wall 0.721925794 s。结果 14,245 B / SHA `e8fecd974395c0e949ff705c054a3ee3bf4add0b3f5d55e9469215982c02ead4`。

## 失败的精确位置

归档 `windows-0.62.2.crate` 为 9,360,572 B，SHA `527fadee13e0c05939a6a05d5bd6eec6cd2e3dbd648b9f8e447c6518133d8580`。原 64 MiB 单包帽在第 466 项 `src/Windows/Win32/Networking/Clustering/mod.rs` 触发：此前 66,400,883 B，加该项 994,227 B 后为 67,395,110 B，超过 67,108,864 B。该项没有触发 32 MiB 单文件帽。

完整 windows 包是 701 文件 / 114,212,919 B，最大文件 4,092,478 B；其中前 465 文件 / 66,400,883 B 已存在。剩余 35 包合计 1,793 文件 / 211,404,892 B；扣除已经存在的 windows 前缀，待追加恰为 **1,328 payload 文件 / 145,004,009 B**。

最终 360 包是 14,157 payload 文件 / 384,531,812 B，加各包 checksum 后为 14,517 文件。payload 仍小于原 500 MiB，文件数仍小于原 30,000。35 包其余单文件最大值 13,204,988 B，也未超过原 32 MiB。

## v2 的精确改动

只有上述 archive 名称和完整 SHA 同时匹配，才使用精确 `114212919` 字节的包上限，并要求最终 701 个成员、完全一致的展开字节数；其他 359 包继续使用原 64 MiB 单包帽。版本、Cargo.lock、360 个 checksum、源码 tree 均不变。

v2 完全删除网络下载分支，不再次下载任何文件。全部 221 个原下载及 139 个缓存归档均按原 checksum 读取。代码另外拒绝 subprocess 与 Python socket 连接事件；这不是整个主机的网络 namespace 声明。

第一个阶段验证 source 的所有文件、模式、Git blob 和完整文件名集合；读取全部 360 份 archive，由实际 payload 重新生成 checksum 映射。每个已有 payload 必须和 archive 原字节相同；325 个 checksum 文件也须与重新生成的字节相同。已有 vendor 文件名集合不得包含任何额外文件。全部旧字节验证完成后，才保存 `PREWRITE_SEAL.json` 并准许追加。

第二阶段只重读缺成员所在的 35 包，使用 O_EXCL 追加 1,328 个 payload 与 35 个 checksum，任何已存在目标均拒绝覆盖。最后重新核验全部 14,517 vendor 文件和源码，再写完整 manifest 及新的独立 `cargo_home/config.toml`。没有删除、改名、权限变更或旧记录替换。

原 vendor 目录因此会新增成员，**不能把 v1 整棵目录称为不可变快照**；原 FAILED result、原下载回执、原 source、原 payload 和 checksum 字节必须保持不变。v2 的前置 seal、新增文件清单和最终清单分别绑定旧状态与追加状态。

## 资源及终态口径

CPU 软/硬 60/62 s、AS 与 H MemoryMax 768 MiB、单核、nice 15、H wall 300 s、内部 alarm 280 s、终末 wall 290 s；这些与原事件相同。仍是 32 MiB 单文件、500 MiB payload、30,000 payload 文件、12,000 目录、深度 32。metadata 增加 16 MiB 写前累计帽，单文件仍 4 MiB。所有 payload 追加的数量和字节总和在写前阶段已经精确固定。

395 次 archive 读取共 76,160,693 个压缩字节，预读预算 96 MiB；其中 35 包第二遍的读/解压成本计入新事件，不冒充复用零成本。原 source 做前后两次核验；源、归档、所有已有文件的再次读取和最终核验都在新事件预算内。

初始 free-space 门由 v1 的 4 GiB 改为 3.75 GiB，因为原事件已经安装了 239,527,803 payload 字节。原持续 3 GiB 门保留；成功时及 stdout flush 后额外要求 3.5 GiB 空闲，为已审 build 的输入完成后门留出空间。这里是观察型准入/验收门，不是文件系统硬 quota。新增 payload 145,004,009 B；checksum、metadata、块分配和目录开销另计，不能把逻辑字节当物理磁盘上限。

`RESULT.completed=true` 本身不足以判成功：目录及 result fsync、stdout flush 后的 CPU/wall/空闲空间门、原 H durable exit 0 全部成立才可进入后续构建。信号终止或异常可能仅保留 partial 与 H 原终态，不允许自动换 key 重跑。原 v1 成本、只读诊断成本与 v2 新成本分列。

## 待审的精确文件与身份

源码 `prepare_continuation.DRAFT.py`、`PROTOCOL_DRAFT.json`、`PREPARED_LAUNCH_DRAFT.json` 与完整 `V1_TO_V2_SOURCE.diff` 同目录。当前 protocol 的 `input_continuation_authorized=false`、`build_authorized=false`。建议唯一新 key 为 `wsp0b80-x230-input-continuation-reviewed-once-v2`；在批准并冻结前不能启动。

原 source/transport/result 留在 X230 原路径，当前完整原字恢复与失败回执亦保存在共享 workspace 的 `f64_x230_recovery_v1`。旧 24,746 B build driver 因本地 `/tmp` 重置丢失，尚未声称恢复到原 SHA；它的重建和最终 build 冻结继续单独审阅，当前不运行任何 build。
