# READ49 F64 Runtime：X230 输入准备与唯一构建封套

## 本批状态

本批保存已经完成的输入准备和已审阅、已启动的独立构建封套。它不包含模型前向、训练、DP、MCP 参数修改或生产安装。后续构建完成结果另立目录保存，不覆盖本批尚未宣告完成的事实。

构建 key 为 `wsp0b80-x230-fixed-runtime-build-reviewed-once-v1`，原 H job 为 `1a29d1a1c58-d253-939e`。源 27,045 B，SHA256 `072ec12d24eb65bed4a4bc50ed650b2e7efeffb6c92b17934044cb4fbb426785`；冻结协议 8,445 B，SHA256 `bdd8b23316694cd4fbdc3b1e101440204e682c01cae2fd1f8d6320eda9d3f3eb`。五件远端文件已完整读回逐字相等。只将协议 status、execution_authorized、cleanup_authorized 三字段改为已批准状态，原驱动不变。

## 与已完成工作的关系

实际 Pocket4 F32 工件已经完成 HIA 返回字作为 MCP replacement 唯一来源的闭环；原生逆字和正式 restore 分别恢复完整 9,988 B。该资格已发布 Runtime commit `c1a3ddcc87db61ec6a67047acc00f68d20db55df`，不能代替 F64 READ49/196 字事务。

上游 READ49 提供真实 F64 原始缓冲区及本地 v9 HIA 核，但其 Python/SQLite owner 不是 Rust safetensors MCP。已知证据包未保留原成功 F64 Rust CLI 的完整 binary。ROG 原构建失败、取消和退役保持；本次不恢复这些目标。X230 使用新私有 target/tmp，完成后只保留单链接必要 binary，其余按有界库存与原 SID/PGID 静止门清理。

## 固定输入及原失败

固定源码 commit `3c9ee04059f2e9b5f7258b9f1ed7fa6e80e8283d`，tree `0239a5b8aacf88df4aad5a074962e19b7486b4a6`；1,137 个源文件、27,382,626 B。Cargo.lock 90,199 B，SHA256 `d3cda2ac15280c6c5dc864dee1a2eb8481ccbca790d71c54d7ed698c12e79050`。360 包均来自该 lock；原 Git blob 及依赖 checksum 已逐项核验。

首次准备完成 221 次下载、40,799,857 B，另复用 139 个已有锁定归档，随后因 package extent 门失败，0 Cargo。仅 `windows-0.62.2` 展开总长超过 64 MiB；固定第 466 个成员使累计量越界。独立只读头部诊断确认该 archive 实际 701 文件、114,212,919 B，最大单文件 4,092,478 B。

续接只为此精确 archive SHA 声明真实 extent，其他 359 包仍保持 64 MiB，整体 vendor 保持 500 MiB；不重新下载。实现先核所有旧记录及已存在字节，封存 prewrite seal，再 O_EXCL 补缺并全量后核。vendor 目录发生受控追加，不能称其为物理不可变的 v1 目录；原失败记录和既有文件字节保持。

| 已完成阶段 | 原 H job | 结果 | CPU / wall 秒 |
| --- | --- | --- | --- |
| 原准备 | `1a29cee7918-d253-8fbc` | FAILED：package extent；0 Cargo | 53.725014 / 150.439364 |
| extent 只读诊断 | `1a29cf67efb-d253-907a` | 固定头部与剩余范围确认 | 0.761619 / 0.721926 |
| 补缺续接 | `1a29d02e1a6-d253-9189` | durable 0；0 网络/0 Cargo | 16.002990 / 18.222586 |
| 已存元数据打包 | `1a29d076d4d-d253-91f7` | durable 0；8 个元数据文件 | 0.197497 / 0.168296 |

上述各收据口径不含全部观察和运输成本，不与新构建计时混算。补缺新增 1,328 个载荷文件、145,004,009 B 及 35 个 checksum 文件；最终 vendor 共 14,517 文件、385,885,422 B（含 checksum）。

完整元数据 ZIP 为 1,584,188 B，SHA256 `739c029cdb226f0e33cf196911ca9d964897cff488937ca6d9ef76a08058ce63`。25 块全量回收核验，8 成员 CRC 通过，解压共 5,667,374 B。`COMPLETE_INPUT_EVIDENCE_INDEX.json` 保存完整成员 hash 和远端/本地位置。Git 本批包含小收据与完整归档索引；不冒称已将大清单或 dependency 源码全文放入 Git，也不冒称该 ZIP 已入 Library。

## 新构建资源与身份

命令 `cargo build --locked --offline --all-features --release --bin hepta-runtime`。新 profile 固定 opt-level 0、LTO false、codegen-units 1、debug 0、strip symbols，因此成功时仍是新 binary 身份。此前丢失的 24,746 B X230 草稿未恢复；本批 27,045 B 重建源经根节点重新全文审阅。不能借旧整套测试作为此新 binary 的执行资格。

H 为 1 CPU、4 GiB 物理 cgroup、1,500 秒。child CPU 1,130/1,140 秒、虚拟 AS 12 GiB；parent spawn 后 30/32 CPU 秒。整个 H cgroup 早停 CPU 1,130 秒，完成门 1,200 秒和 wall <1,480 秒。初始观察 MemAvailable >=4.5 GiB、输入落盘后 disk free >=3.5 GiB；运行期 free >=1 GiB。

target/tmp 周期及终末门 2.25 GiB，清理库存帽 3 GiB；5 秒轮询不等于文件系统硬 quota。每文件硬帽 512 MiB，合并日志周期/终末 4 MiB；元数据写前累计 32 MiB、每文件 8 MiB。保留 binary <=128 MiB，按测得字节数限定复制并独立读回。

源、vendor、config 前后完整核字节、mode、文件名集合，这是身份检查而非物理写拒绝。Cargo offline 也不是 OS 网络 namespace。固定 cargo/rustc/gcc/ld/ar 可执行文件哈希；不声称全部动态库冻结或跨环境 bit reproducibility。

清理只操作本次新 target/tmp；先有界观察原 SID/PGID，无存活后代方可继续。存活或未知均拒绝清理，不扩大 kill 权限。SIGTERM/INT/XCPU 尽力处理，SIGKILL/OOM/host loss 可能阻止 finally。不能凭 unit 消失推断完成。

## 后续验收

成功必须同时具备 H durable exit0、完整终末资源门、源/依赖后核、binary 全字 SHA 和 owned cleanup 收据，Cargo exit0 单独不足。该事件不执行 binary、不测试、不模型。之后 HIA → F64 MCP → 逆编辑/正式 restore 需另绑实际 binary、权限、输入、CAS/代际及已知科学拒绝回执。已失败候选不得采用，NDU 未定价和模型质量失败仍独立保留。
