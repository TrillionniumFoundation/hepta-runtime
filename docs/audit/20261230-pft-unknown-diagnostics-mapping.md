# 诊断补丁 CI 的 REA 源码账本一致性修复

## 结论

固定 `2fb5a282c4b96634b173b291150b48b2354e876a` 上，原 `check_mapping` 的失败由一条过期的 `jobs.rs` 身份及其汇总摘要引起。已用原生成器构造最小候选，再通过原 `check_mapping` 全值检查；候选只替换账本的三行数据。没有修改检查器、映射范围、原 discovery、资格或 PASS 条件。此本地检查不把原失败 CI 改称成功，也不是部署回执。

候选对应仓库路径 `docs/qualification/rea-original-discovery-20261225/LEDGER.json`，776022 B，SHA-256 `86fe20ab18a7fe7919957f4dcd51a41950d95da479d5b356fc814e0e80d7b2cd`。最小 diff 为 923 B，SHA-256 `57f562d2c55884c837a9b13f7cbe7632d68071e4c97b1e2b31fe62f936d55a7f`。Git 更新由 root 执行，本次未写 Git、未重新触发 CI。

## 原失败与精确原因

原 CI `52935611591` / job `163888954782` 的完整日志记载：这一 job 已执行的 Rust 阶段 3028 tests passed、46 skipped；原 capture 检查通过；随后 Frozen REA local mapping 报 `stored ledger differs from current repository mapping/source projection` 并 exit 2。原 CI 终态仍为 failure。本次未重跑 Rust、原 29/9 Python suite、capture、provider 或旧实验。

原生成器 `scripts/rea_compatibility_ledger.py` 为 37735 B，SHA-256 `c69503f5c4356c8bc85a6020fb3b53549d215d9589e447742b50f0f81cc52f9f`。其 `runtime_inventory` 按固定 map 的 source_paths/tests 加 server/cli/main 读取当前字节，`check_mapping` 先核 immutable catalog snapshot，再调用同一 `assemble_ledger` 并对比整个 ledger。因而它要求的是当前源码映射与保存账本一致，不是重新认证原 upstream catalog。

从固定 2fb ref 的正常 contents API 获取 373 个映射路径，全部通过返回 Git blob 与本地原字节复算。连同原 ledger/env/generator 与 inputs/map/pin/probe/consumer 等支持材料，共 383 个固定文件、8537406 B。对373项比较，372项完全一致，只有下项改变：

|字段|原账本|固定 2fb 当前源码|
|---|---|---|
|路径|src/mcp/runtime/jobs.rs|同一路径|
|字节|211339|213640|
|SHA-256|88efa86c5edb7a96f3c57fb40944a0ac43157a71a4bd624a711fc53669d1fdf0|2e98aa32065b73ce34488828e43b11c50c25030e4b751555aadc43b6917335e5|
|source_manifest_sha256|5436e747124508dc7deb4132c2c1b080c16b64710a7f95bf01f138d46b3c555c|026cc328481b2bad944139042e95d85c44ed2400d8c6725819bd7b1fa247134f|

诊断补丁也修改 ssh.rs 并增加两个测试文件，但这些文件不在原 map 的373项中。本修复没有借此扩张或削减 map，也不把逐字节清点冒充对373份源码的完整语义审查。

## 原资格保持

原 ledger 的229条工具行逐值不变，37个接口、18个family、187 absent / 23 partial_operation / 19 related_facility、qualified_tools=0、open_tools=229全部不变。原 environment、upstream/catalog身份、行为门、依赖评估、历史 baseline/capture字段也全部不变。候选不能由这次修复获得新的 provider parity。

原 `docs/rea-native/compatibility/REA_6_8_0_QUALIFICATIONS.json` 在固定 ref 的正常 API 返回404，原 ledger 没有 operation_evidence 行。保留原消费者源码和原 `index.exists()` 分支，没有删除 index 来绕过消费。两次 generic tree 读取均为 Transport closed，未把它们当完整树观察；所用373路径由固定 capability map 确定，均通过固定 ref 内容 API取得。

已有 immutable snapshot 精确摘要仍为 `1997c90ca7c68bbaa89803b2c9b57299df8418b3212a97da0a2c2058e99e2815`。检查明确记 `raw_reference_authenticity=NOT_REVERIFIED`：没有重下载或重新认证原 catalog/cache/npm/source package。

## 新增检查与实际成本

执行 freeze SHA-256 为 `9156a992aef201d7d07f5c613c00c6ac48709ba1854834c1f56d0c62beadf159`。只执行一次新 stdlib 元数据任务：外部显式 `assemble_ledger` 1次、`check_mapping` 1次（后者按原实现内部再 assemble），保存写出对象并重新解析相等。运行前后383份输入身份一致，执行源和freeze一致。普通失败会留下 partial 记录，没有手写 PASS。

完整新 child CPU 为 0.36655699999999997 s，wall 为 0.36811208200015244 s，峰值 RSS 23992 KiB；exit 0，正常回收，无 timeout、kill。profile 为单 CPU affinity、256 MiB地址空间、CPU10/11秒、wall20秒、cleanup5秒。child prefix CPU 0.264004975 s单列，不能与完整child相加；源码获取、hash、写作、归档和工具成本不由完整child覆盖。

结果 `REBUILD_RESULT_V1.json` 为131159 B，SHA-256 `4969aa723d35002fc32b7c74d2e68edf4000ffd30a580844389a56270b835ce1`。原 CI 与原 capture 原件、383文件原字节、取得响应、新协议及完整新输出均封存。提交后实际 CI 结果仍需由后续新的终态记录说明；当前没有 live 服务变更，原 launch/retirement UNKNOWN 没有因此闭合。
