# 真实 9,093 cut + 95 aggregate：V1 失败原件与 V2 最小修订

本次已完成的是 **V1 普通执行的明确失败与完整原字保全**。V1 在保存结果身份检查处正常 exit 1，原生意图/返回、ELF copy/load 和 reference 都为 0，尚未构造目标 buffer。V2 目录保存新的独立冻结源码和请求；本发布没有 V2 实际执行结果，不以源码状态代替机器资格。

## 确切失败点

新调用者把两个不同含义的 SHA 要求相等：

| 字段 | 实际含义 | 原值 |
|---|---|---|
| ALL147_INVERSE_RESULT.geometry_sha256 | 既有原始 147 族报告 | 5ee65e47f1c4182ad38052b3bec9ced1601a1e4d0a9cf8aab0ac37b48c0356ce |
| GEOMETRY_DOMAINS.original_family_report_sha256 | 同一原族报告 | 5ee65e47f1c4182ad38052b3bec9ced1601a1e4d0a9cf8aab0ac37b48c0356ce |
| Geometry.sha256 / STATE header 的 geometry commitment | GEOMETRY_DOMAINS.json 完整原字文件 | e7165d353240dde045c6a2c7b6130fa15029bbab5b336b0b55480fdedb3306be |

原 producer 的 `shared147_inverse.py` 明确把 FAMILIES_SHA256 写入全局结果；原 geometry decoder 先固定 original_family_report_sha256，再以 expected file SHA 构造 Geometry。新调用者错误地比较这两个类型。五项原检查中，parent、status、两个 false scope flags 均匹配，唯一失败是这项 SHA 类型错误。原数据和旧机器输出并无由此证据证明的不一致。

V2 同时显式绑定两个 SHA：完整几何文件原字和原族报告。其余 11 个执行源码不变，变更的另一个文件只把独立执行 key 从 v1 改为 v2。原输入、parent、flags、ELF、9093+95 调用数、完整原字比较、全部空族及资源上限不变。没有改写旧结果或删除来源门。原全局 147 行 / 190 个 active arm 的 schema、u64 字段、witness 和 empty-state 列表只做保存字段检查，没有重新求区间或调用 RealPlan。

## 原始成本和执行边界

V1 父 CPU 0.661135229 秒，wait4 子 CPU 1.187591 秒，合计 1.848726229 秒；子 wall 1.219474898010958 秒，终态前 launcher wall 1.7866376409947407 秒。一次实际 byte-plan 已进入，失败后没有返回；未完成阶段的局部计时为 0 不能解读为零宿主成本。完整 14 项 manifest 载荷 70,033 字节已逐字核对；CALLS 仅 64 字节 header，无目标记录；EVENTS 有一条事件。普通 child exit 1，full_collection=true、unknown=false、cleanup=[]，没有自动重发。

这项新实验的预定作用是固定保存输入下的机器组合：9093 个新 cut 输出的整个 480 字节 H26 请求与旧实际 H26 请求一致后，才引用同一旧输出；随后 95 个全 319 状态 aggregate 与原 local/global interval 和 witness 全字比较。52 个几何空族保留。它不构造新参数、重算 Actor/DP、发布模型或证明完整自动规划器。

## 持久保全

- V1 全失败原件 45 成员 ZIP：2,737,553 字节，SHA-256 `787203a8ae7a8e997582fd76f8d9cce7c525e4ccf12069783af800b42149e70a`；Library `libfile_fde3_f-2beb5e9724708191aba3edac422a9b19_8da960a3c0b48191a74898256d846263` v0。
- V2 完整准备 117 成员 ZIP：2,951,402 字节，SHA-256 `6e629e0d8c565ca788e40d3c927db4f8cf5686df8e20996eaff59f79c9b87fd6`；Library `libfile_fde3_f-5e522780fbb88191b16c98db05335b21_8da960a3c0b48191a74898256d846263` v0。
- V2 protocol：`27d6b6f7e588d862da2a64354477559909e08f12f51037700cea3ddb88297872`；request：`2d6976a29e83dcbea46a442afdfa0d750297c7a8d4a3123c3d3d22c6c8b46f48`。131 个冻结输入，共 55,269,019 字节；包括 V1 原失败证据和原 producer 身份语义源码。

本发布保留 source_v1 快照、failed_v1 原失败证据与 source_v2 差量。旧 40case、9,093 H26、18,117 inverse 等已经完成的资格没有重跑。新的9188机器调用须由根节点依据独立V2合同唯一派发，并另存实际结果。
