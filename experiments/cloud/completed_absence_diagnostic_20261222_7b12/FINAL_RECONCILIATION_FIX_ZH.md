# 已完成 Colab 作业的缺席核账：只读阻断修正

## 结论

此补丁改进已完成作业遇到 `FIXED_RUNTIME_NOT_FOUND` 时的证据诊断，不解除现场阻断。当前账本缺少原 job owner 的持久排他完成 fence，也没有绑定同一账户/endpoint/profile/job 集的分隔缺席观察。即使终末回执和全部缓存均通过，仍返回 `COMPLETED_ABSENCE_REQUIRES_FENCED_EVIDENCE`、退出码 2，`eligible_for_close=false`、`release_confirmed=false`、`resource_bookkeeping_closed=false`。

没有部署，没有访问现场账本，没有调用任何真实 cloud release，没有修改生产控制记录、锁、dispatcher 或 allowlist，没有重跑科学作业。所有资格数据均为独立临时目录中的合成工程 fixture。

## 当前源码与最小修改

基于 hepta-runtime PR558 的固定源 `ccc74a3dacaf01b45973b0c63a62fe0e473b5c3d`。该源的 `_release` 在登记 `release_submit_attempts` 前调用 `_assignment`；bound 实例缺席便抛出 `FIXED_RUNTIME_NOT_FOUND`。`_reconcile` 只有 release_unknown/released 的旧路线可以将缺席归并为 released。router 的 collect 会把 released 标成 release effect confirmed。这三个层次不能靠单次 inventory=0 合并。

仅修改 `tools/cloud-compute/colab/manage_colab.py` 的 bound+缺席分支及错误输出，新增 `completed_absence.py` 与对应测试。router、adapter ledger、旧 release/reconcile/unstarted 状态机均不修改。多个同名 endpoint 仍按原错误拒绝，不能把歧义视为缺席。

新诊断依次校验：

1. 当前认证账户与原记录一致；owned runtime/kernel、提交计数和 bound 身份完整。
2. 确定性 scoped profile 路径、profile fingerprint、原 endpoint/kernel/client session 与固定 jobs 目录一致。不能换成一个空账本。
3. 原只读账本中，所有匹配 endpoint/profile/kernel/session 的作业没有 active/unknown；必须有实际 dispatched 的终末作业，不能把未执行取消冒作已完成。
4. 原 payload/code/profile、终止回执、cloud process-group stop、退出状态、manifest 身份及精确哈希完整。
5. 请求产物与 stdout/stderr 全部在 manifest 中，逐字节核对已存在的私有本地 cache。拒绝缺失、同长损坏、软链接、硬链接、路径变化和不匹配的 manifest。
6. 每个 cache 读取前后比较 descriptor 及当前路径的 dev/ino/size/mtime/ctime/uid/mode/nlink，避免把读时变化报告为稳定核验。

所有检查通过也只说明这个只读快照中的证据完整。返回的缺项清单不可由调用方布尔标记、临时 JSON 或手工改 phase 填平。

## 关键并发反例

新增测试在缓存核验过程中，用已经加载的同一 profile 调用原 Ledger.submit；SQLite WAL 允许该写入与只读 snapshot 并行，新 queued 作业确实出现。诊断仍拒绝关闭，下一次快照明确报告 active job。这说明“先读无 active，再写 released”存在实质竞态，不能使用无排他性的读快照作为资源核账许可。

另有完整缓存仍 blocked、账户/endpoint/profile 变更、所有 active 状态、缺账本、伪造 stop、缺 manifest、漏请求工件、缓存完整性、重复 reconcile 零记录改写，以及真实 `__main__` CLI 加载诊断模块的回归。router 集成测试验证两次新 blocked 错误后，原 record、RELEASE_PENDING、release effect unknown 和 reservation 全部保持，没有第二次 release。

## 未来真正闭合所需的最小合同

必须在原 job owner 内原子建立持久完成 fence：与排除 active/unknown 的检查处于同一所有权边界，并阻止旧 profile 的新 submit/claim，保留同 key 查询、status/read/fetch。还需要与原账户、endpoint、profile、job 集和 stop/collection pins 绑定的独立分隔缺席观察，具有明确的新鲜度和时序合同。单次缺席或账户总消耗率为零均不足以替代该证据。

完成缺席必须使用独立结果类型，原 release effect 的 unknown 历史不得改写成 confirmed；不能借用 never-dispatched 的 unstarted 路线。跨持久记录的崩溃恢复必须能依据原 owner 已提交的 fence 重放同一回执，不能接受调用方自报完成。新合同及其部署身份需要单独评审，此补丁没有实现可绕过的关闭入口。

## 测试与成本范围

目标资格为 22 个新 Colab 回归、1 个新 router 集成回归，以及原 unstarted/scoped 28 个、原 router 46 个，共 97 项。最终 ROG 的源 pins、实际通过数、进程退出码和日志以 `QUALIFICATION.json` 为准；这不是完整 Rust 仓库 CI 或生产部署资格。

首次本地回归有一个错误类别断言过窄：私有路径检查提前拒绝 hardlink，返回通用 invalid 而非后层 cache-not-private。仅修正测试允许这两种拒绝，未放宽生产检查；随后加入读取稳定性和 CLI/route 回归。

诊断会进行真实只读 I/O，最多核验 64 个绑定作业、累计 1 GiB cache，按块读取。重复 inspect/reconcile 可能重复读缓存；不能声称零 I/O。这里的“零修改”专指没有控制状态变更或真实云端 mutation。旧 `release_unknown` 的既有语义未在本次最小补丁中改动。

## 正式隔离资格结果

ROG 作业 1a2a0d0e51c-d253-eac1 原次执行成功、exit 0；50 项 Colab 与 47 项 router 测试全部通过，共 97 项。Python 3.14.4、SQLite 3.46.1；测试子进程 CPU 0.630248 秒，测试阶段 wall 2.799619 秒。源闭包 SHA256：20b74a03a1e18b759c4bf7cbcd247804a5bbd2f062358d6b9ebe7974e87ba8f0。资格使用临时合成账本及 fake provider，没有真实云调用、现场账本读取、生产修改或科学重跑。源码资格不解除原现场 RELEASE_PENDING。
