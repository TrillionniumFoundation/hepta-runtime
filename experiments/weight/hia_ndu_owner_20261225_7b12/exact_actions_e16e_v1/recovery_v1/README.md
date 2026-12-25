# File-backed SnapshotOwner restart recovery v1

已完成真实子进程崩溃／重开资格验证。最终一轮：24 个子进程、9 次有意 SIGKILL、21 次原 HIA native patch 调用，exit 0；CPU 2.614133 秒，单 CPU。三轮实际累计 CPU 6.477133 秒，全部原结果和中断／失败记录保留，低于 60 秒预算。

公开证据为 `QUALIFICATION_SUMMARY.json`，只保留计数、退出码、源代码身份、资格验证范围及去敏后的恢复尝试状态。原始结果保存在 `private_evidence/RESULT.private.json`，三轮执行谱系保存在 `private_evidence/ATTEMPTS.private.jsonl`；原始 SQLite、CAS、完整命令和中断／失败记录均保留在私有证据中，不属于公开交付物。

## 现有缺口与补全

冻结 revision2 `wsp_parameter_owner.py` 支持 SQLite WAL/FULL、持久 owner identity 和已完成请求幂等；没有 restart recovery API。SIGKILL 不执行异常处理，因此 native 输出之后、`_finish` 之前可留下原 `intent` 与 reservation。旧操作不允许重派，这条规则保持原样。

`recovery.py` 组合原 `SnapshotOwner`，不修改其源码。新增独立 `recovery_runs` 与 `recovery_attempts`，保留原 operations 全部行；通过唯一请求摘要阻止换 key 绕开上限，同一恢复最多三次显式尝试。完成恢复、head、versions 和恢复回执在同一 SQLite 事务提交。未完成尝试在独占重开后保留为 interrupted；原生拒绝或校验失败保留为 failed，不发布 candidate。

每次打开都没有当前进程授权，`consume/stage/decide/recover_parent` 默认关闭。外部持有的完整 owner identity 必须匹配；原 owner/wire/HIA source SHA 固定，native image 必须匹配。调用者提供的受信任 admission validator 必须验证当前进程新取得的 lease，旧持久 lease 不自动复活。文件锁限制合作写入者并行打开；fork 后也拒绝沿用当前实例。

恢复只退回已记录 parent，不接纳未完成质量评估的 candidate。若 stage 从未发布，保留已提交 parent 并解除其原 reservation；若 candidate 已发布为 quality_pending，则调用**原** `SnapshotOwner._invoke`，用原 edits 的逆 word triples 和新授权的同一 native image 重建完整 parent，逐字节比较后发布新 generation/epoch。中断的 inverse 可以在新进程中显式重新计算，因为原内核只写临时 borrowed buffer，CAS 对象不可变；这不是重派原 unknown 操作。

## 已覆盖的真实边界

| 场景 | 观察与结果 |
| --- | --- |
| native 首次写 candidate CAS 后、stage SQLite commit 前 SIGKILL | 原 head 仍为 parent 且被保留；旧 key 返回 `E_WSP_UNKNOWN`；恢复不重新执行 stage，不增加 native 调用。 |
| stage commit 后、quality 前 SIGKILL | candidate 保持隔离；新进程 fresh admission 后执行原 inverse，恢复全部 196 个 F64 words。 |
| quality commit 后、调用者收到持久结果前 SIGKILL | 重开默认仍隔离；新授权后保留已接纳 candidate；原 decision 重放不调用 quality 或 native。 |
| 原 `decide` rollback 的 native 输出后、SQLite completion 前 SIGKILL | 原 decision intent 保留；恢复以新 lease 完成精确 inverse，原 operations 不改写。 |
| 新 recovery 自身 inverse 后、SQLite completion 前再次 SIGKILL | 第一次恢复尝试保持 interrupted；同 key 在重开后完成第二次，未伪造先前完成。 |
| native 错输出 extent；artifact hash 不符 | 留下 failed，head 继续隔离；正确重试后保留失败记录并完成。 |
| owner identity、image、旧 lease、重复 key 不同请求 | 在对应边界拒绝；新 key 不能重置三次失败上限。 |
| 完成 recovery 再重开／重复调用 | 完全相同回执，零新 native 调用；重新打开仍先要求 fresh admission。 |
| SQLite head 在消费边界被另一个原 owner 更新为 pending | 消费只读取一次已校验的 immutable snapshot，不会第二次读 head 后泄露新 pending candidate；之后消费拒绝。 |
| 第二个合作 recovery owner 打开 | `E_RECOVERY_LOCKED`，零 native 调用。 |

参数全为合成 196-word F64LE 对象，147 个授权 edits；未编辑部分包括 negative zero 与 subnormal 的精确 bit pattern。最终夹具不预先创建 candidate 文件，首次物化必须来自真实 native 输出。初轮夹具预先物化 candidate 的局限保留在其旧结果中，不以其声称“首次文件写入”覆盖。

## 可移植复现命令与身份

在本目录运行，先将两个变量设为本机冻结 revision2 owner 目录与已核对的原 native ELF。需要 Linux、Python 3 标准库、SQLite、ctypes、文件锁和进程 affinity 支持。资格测试自动选择当前允许的一个 CPU；临时数据由测试创建，不需要复制整仓或模型。第二条命令只整理已有结果，不重复 native 测试。

```bash
python -B qualify_recovery.py \
  --owner-source "${FROZEN_OWNER_SOURCE:?set the frozen owner directory}" \
  --image "${HIA_WORD_PATCH_IMAGE:?set the verified native image}"
python -B prepare_publication.py
```

最终资格命令 exit 0；9 个被杀子进程各 exit -9，其他 15 个 exit 0。私有原始结果含每次完整 argv、预期／实际 exit、stdout/stderr、source pins 和逐恢复尝试。公开摘要的恢复记录是各子进程退出时的观察，重复观察不代表新增尝试。公开整理保留原文件字节；已有私有结果不同时按其 SHA 另存，失败账本不丢弃。

`qualification_backend.py` 通过 ctypes 调用既有真实 HIA ELF；没有 Python/C 替代算术，也没有修改或重编译 native code。`prepare_publication.py` 是资格测试完成后新增的证据整理工具，不在已执行的三轮资格源码集合中；摘要中的 `source_pins` 对应实际受测源码，而不是事后重写的身份。

原 owner SHA：`9e8001d43edfc295c1f8bcec65e4c6bfea86ed0d1c02d6eb552242e6fffa1dcf`。

原 HIA patch source SHA：`91605d01e9ecd2cadb718ebb8ad87711b1e9a790155bb531384329c222dc379f`。

原 native ELF SHA：`233cc1dca6cd0a5fe9dd3ad8c92876c53b12d380bb5a8c706b3d90fe89a75811`。

## 集成边界

`recovery.py` 是 Python 持久化／授权编排，HIA 只承担原生 word patch。这里的 fresh admission 是明确标记的隔离测试 capability，不是再次进行生产 Worker/CodeLease 接纳；接入真实 runtime 必须使用真实服务的 admission validator。本轮不重复主线程已完成的 16 次正式 Worker/API 测试。

现有 owner 管理 immutable artifact generations，不是原地修改运行中模型张量；CAS/fsync + SQLite + SIGKILL 测试不等于硬断电、磁盘损坏、跨主机迁移或恶意进程防护证明。所有应用读取者／写入者必须采用该 wrapper 的隔离与锁约定；绕开 wrapper 直接使用原 owner 不受其启动授权门约束。质量 callback 为合成夹具，本轮不声称真实模型质量接纳或 production application。

可移植位置建议为既有 `experiments/weight/hia_ndu_owner_20261225_7b12/exact_actions_e16e_v1/recovery_v1/`，明确依赖冻结 revision2 owner。公开清单为三个原受测 Python 源文件、`prepare_publication.py`、本 README 和 `QUALIFICATION_SUMMARY.json`；整个 `private_evidence` 目录及任何重新生成的未整理原始结果均不属于公开清单。尚未执行发布、Git commit、Library 上传、部署、生产 owner 操作或云端重试。
