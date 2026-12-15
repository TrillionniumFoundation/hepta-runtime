# 固定 66 原生调用：严格折行回读的新隔离版本

## 本次改变

本包只准备新运输版本，尚未安装、注册、plan、分配或运行。严格 LF/CRLF 解码模块已经通过一次 18 项离线检查，根节点已发布 `fadcc9923fdb0f37321ecb91d95ed9cddcca9fae`；本次不重复它们。

新版本标识为 `wsp-private-inputs-folded-20261215-5177-v2`，新 Router 请求为 `wsp-q32-fixed-label66-folded-20261215-5177-v2`。原请求已按其原 ownership 证据退役为 `RETIRED_REMOTE_ABSENT`，原 TAR PUT 的未知回读、原关闭错误、unassign 0 和 native 0 均保留；退役不称为 provider release 成功。

新的 job release 9 文件与 compute release 20 文件，加一个命名 entry 和两个新任务控制文件，总计 32 文件、3 个新根目录。已有 account entry、dispatcher、认证与默认入口保持原字节。只会另提议一个 schema-2 job registry 项；安装器本身不写 registry，必须经根节点独立审核后使用原 H 条件写入。

## 最小差异

- `colab_input_stage.py` 是已审的 21,412 B 严格折行实现：只去掉 ASCII LF/合法 CRLF，拒绝裸 CR、其他空白、非 ASCII 与非规范 Base64，再核原解码长度/SHA。HTTP status/wire bytes 无法在此接口取得时保留 null。
- `remote_runner.py` 只改第一行版本身份注释，执行体逐字相同。旧 dispatcher 以 runner SHA 绑定历史 job；新版本需要唯一 SHA，不能以相同 runner SHA 注册两个不同 release。
- `bootstrap_fixed.py` 只换固定 release 根路径。compute 18 项闭包沿用已经安装的 cleanup 版本，保留 `verified_execution_path` 修复；其余 runtime 身份不变。
- 云端源仅换配置中的一个 request-id literal；私有清单仅换 owning_task。TAR 路径、31,733,760 个原字节、66 成员、全部 21 个数值源、原 ELF、数据、任务内部根路径与 66 调用预算不变。
- 14,977 B 原安装器只改 label、命名 entry 允许路径、包成员计数 22→5，以及从已绑定旧路径读取复用 dispatcher。全部预验证/create-only/fsync/原 map 备份/最终闭包审计与失败保留逻辑不变。

## 分阶段执行和证据

1. 根节点审核本包后，按原 create-only H binary_write 写一次 106,124 B carrier，再调用唯一安装请求。outer 先核 carrier 与 installer SHA；stdin 的完整 manifest 由 installer 核 SHA。安装阶段 1 CPU、512 MiB、20 CPU 秒、25 秒验收 alarm、40 秒 H 进程组限时。其输出为 STAGED_UNREGISTERED、32 个目标身份、原 map 字节与拟议 map，以及尚未执行的条件 map 请求。
2. 根节点审实际闭包后才条件注册新项，旧 map 7725 B / 808af2eb… 的版本必须相同。若已改变或任一目标存在，停止并保留证据，不覆盖、不删除、不换 key。
3. 注册核实后只运行本包的 plan。实际 parser 要求 execute/inspect/collect 使用 `--request-id`。用户声明 18 个 artifact；保留名 `hepta-input-attestation.json` 由 Router 添加，不能作为显式 CLI artifact 传入。plan 只形成控制元数据，要求 PLANNED、effects 为空。
4. 根节点核实际 plan/source envelope 后，另给科学 GO，才一次 qiqian CPU allocation、一次 TAR PUT、一次原 66-call child。未知效应只观察同一 owner，不重复 PUT、run 或分配第二 runtime。
5. 先取原 child 终态，再使用正式 collect 验证全部原产物并关闭/释放原租约。只有实际 release phase 为 released 并有 outcome.resource_released 证明时才报告资源已释放。没有顶层 release 子命令，不能猜命令。

provider 300 秒、child owner 120 秒/CPU 60 秒/science 90 秒/finalization 105 秒，原数值输出最多 64 MiB；传输封装最多 16 个 8 MiB shard，collect 明确 130 MiB。ROG 控制预算 1200 秒不是新增科学预算。输入 Base64 最大 43,425,146 字符（含 CRLF）仍在原 68,157,440 B response cap 内，不调大网络上限。

## 适用范围

本包把已有接口修复接到新的真实版本，未新增模型编辑、训练、LP、host reference DP、native build 或旧资格。18 个定点 fixture 的通过不等于真实上传已成功，也不能唯一断定原 StageError 的原因。实际执行必须逐项收回 owner、原字节 hash、raw stdout/stderr、H 终态、原 native 计数和 release 证据；失败和未知保持原样。
