# F64 原生算术资格 q2：运行环境元数据修复

## 已发生的 q1

原封存协议 497776c6… 已按唯一请求执行。job `1a2b2d07944-d253-304cd` 明确 failed / exit 1，输出完整且持久；没有 UNKNOWN，也没有自动重试。运行器注入 `HEPTA_RUNTIME_JOB_ID` 后，旧检查拒绝所有 `HEPTA_` 键，导致在导入 Hepta、创建 service 和执行任何算术前失败。

原 RESULT 保留：0 Core、0 native、0 owned、0 Actor、0 fit；wall 0.0031395659 s，coordinator CPU 0.001627304 s，最大 RSS 21388 KiB。实际资源 cgroup 已核：CPU 25%、1 GiB、nice 19。独立只读 job `1a2b2d47132-d253-30566` succeeded / exit 0，确认原 run_q1 恰好只有 NATIVE_PROTOCOL.json 与 RESULT.json，没有 service、执行 intent、调用日志。该审计只输出 Hepta 环境键名，没有读取或保存账户配置或凭据。

## q2 的精确变化

新 recovery_environment.py 仅允许 `HEPTA_RUNTIME_JOB_ID` 作为调度元数据。它先拒绝任何其他 HEPTA_* 键，验证编号格式，再从当前子进程移除这个固定键。原 native_environment.py 的禁止所有 HEPTA_* 检查及全部 310 package / 203 support / 121 dependency / linker / ABI 源检查逐字不变。异常输入拒绝前不修改映射。5 个纯字典功能例已通过，0 Core/native/Actor，未重跑数学例。

协调器新增原 q1 证据的前后只读核验以及元数据规范化；新输出在独立根的 run_q2。旧 q1 的源、输入、协议、输出均保留。新 protocol 的 prior_attempt 绑定原 failed 终态、RESULT、独立零 effect 审计和原完整源 pins。只有 qualifier 的接线发生变化；HIA、整数模型、Fraction oracle、95 个固定例、ABI 预算和原始科学范围完全相同，详见 SOURCE_COMPARISON.json 和精确 diff。

## 调用与资源上限

q2 最多 190 Core + 190 native，0 warmup、0 owned、0 Actor、0 fit。q1 实际消耗 0，两轮累计仍最多 190 + 190。outer 300 秒、inner 270 秒、CPU 25%、1 GiB、nice 19；64 MiB 是事后完整产物审计上限，不是文件系统配额。依赖已完成的六 CPU 云账号不 ready 快照，注明其旧观察时间，不声明最新云状态。

必须先经 root 审核、Git 发表与逐字读回，随后才能按 ACTUAL_REQUEST.json 的新 q2 唯一 key 执行。任何未知结果只读恢复原 job/key，不另开 owner 或重放 evaluation。当前 q2 尚未运行；准备包和这份文档不是 native 算术通过证据。

## 严格能力范围

本方案拟资格 native 整数指令实现的有限 binary64 add/mul RNE 与 compare；不是硬件 F64 opcode，不含 tanh、sigmoid、exp、BLAS 累加顺序、FMA、完整 Actor、模型收益或任意 checkpoint 支持。四个 Core/native role 都独立对照 Fraction oracle；同 image 的两角色只是 API 要求。非法 extent 只有实际 kernel returned 3 才算通过，host ABI 拒绝不可冒充 kernel 测试。
