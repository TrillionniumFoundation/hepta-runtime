# 隔离研究 MCP 适配层的复现范围

本文是执行合同说明。资格状态、实际二进制 SHA 和累计成本必须以最终 `AGGREGATE.json` 及其引用的原始终态为准。

## 源码与构建

本适配层仅新增请求/schema 包装、operator 固定安装配置以及四条服务器路由。原 gzip/F64 owner 的八个摘要输入逐字保持；新适配层另外计算 `weight_gzip_tools.rs`、`server.rs`、`runtime/config.rs`、`mod.rs` 按该顺序连接后的 SHA。原源码来自已发布的 typed gzip/F64 owner，资格完整冻结了 719 个源码文件。

实际主程序需要 Cargo feature `remote-fs`。所保留 R1 事件没有启用它，因此 Cargo 拒绝构建目标；R2 显式启用该 feature 后，遇到固定 sha2 0.11 版本的摘要类型不实现整体 LowerHex 的编译错误。R3 仅把新 wrapper 的摘要输出改为逐字节两位十六进制编码。R1、R2 的失败及 R3 随后的测试编译失败与各自成本保持独立，没有改写成成功。

构建使用固定 Rust/Cargo 1.95、原锁文件和预先存在的离线缓存。两条命令共有下列参数：

```sh
cargo --config profile.dev.package.hepta-runtime.codegen-units=16 \
  --config profile.test.package.hepta-runtime.codegen-units=16 \
  --config profile.dev.package.hepta-runtime.opt-level=0 \
  --config profile.test.package.hepta-runtime.opt-level=0
```

其后分别是 `build --offline --locked --no-default-features --features remote-fs --bin hepta-runtime` 与 `test --offline --locked --no-default-features --features remote-fs --lib gzip_f64_mcp -- --test-threads=1`。固定环境还限制构建并发为 2、关闭 incremental/debug，并指定原 Cargo home、target 与 rustc。完整 private protocol 保存了这些值。依赖缓存和工具链不在源码压缩包内；不能把源码包称为无需外部依赖的完整离线环境。

定向测试只包括本适配层的 7 个指定测试：原请求字段保持、未知字段拒绝、schema 边界、operator 历史 profile 声明、原核心摘要不变、路由 effect/runtime 分类、禁用 handler 拒绝。它们不替代全项目 CI。

## 实际 stdio 合同

使用构建得到的真实 `hepta-runtime mcp` 主程序，启用与禁用各一个隔离进程。协议要求禁用配置隐藏四种工具并在真实 tools/call 时拒绝；启用配置执行六次工具调用，覆盖 patch、subject、validate、restore。

启用阶段使用已完成 R3→576 事务的原请求 key，分别核对原发布、目标 subject、正确保存策略资格、预声明错误绑定的拒绝及 inverse、原 inverse 对账、恢复 subject。它们必须复用原 journal。全部原 artifact/journal 文件、原 source/target gzip 与两组 native intent/return 都要求逐字不变；新 native patch 必须为 0。新的 MCP 审计日志允许单独生成。

这些输入是授权用户的 private 证据。公开仓库只提供通用源码、driver、去私有化汇总和档案身份，不能仅用公开文件重现真实 checkpoint 事务。原 absolute path 冻结协议只对原研究环境有效。迁移到新路径时应建立独立映射、复核原字节 SHA 并冻结新的事件身份，不得声称把旧协议任意替换路径后仍是同一事件。

## 监督与结果核验

构建与 stdio 分别拥有 systemd 控制组，禁止 fallback；start_new_session 不会脱离 cgroup 的资源和终止范围。任何结果必须同时具有 worker 终态、外层监督终态与原 h durable job 退出状态，不能以单一 worker 的成功覆盖监督失败或未知状态。

公开指标只汇总同一事件的 worker wall/CPU。outer wall 包含 worker，不能相加重复计算；原 owner CLI、此前 native 头资格、模型研究事件分别归属各自成本。新 route 资格不产生新的 NDU 质量结论，也不意味着生产服务已安装。

## R4 单独测试事件

R3 的主程序已编译成功，但其整体事件因测试源码中的第二处 LowerHex 编译错误失败。R4 只改这一 cfg(test) 表达式，其余 718 文件保持；独立保留 R3 生产源码 manifest 与 R4 测试源码 manifest。R4 不重新执行主程序 Cargo build，只执行上述原 7 项 test 命令一次，360 秒；driver 450 秒、systemd outer 500 秒、CPU 200%、8 GiB。测试命令仍会编译测试程序，成本计入 R4，不能称零编译或零计算。

R3 生产二进制为 97,019,344 字节，SHA 79bd26cc712240abfb5e77fe0b3029e690e6459648dc02ae17847e95261a3eb5。R4 仅在测试与源码复核成功后发布它的独立 qualified 副本，并要求额外终态回读确认仍为原字节。完整二进制、源码、协议和 R3 失败回执已收入执行前 private 准备包；该包 26,622,841 字节，SHA 258f0edb0e80e9a6db94f5582d6fcb2242779fcdc4e3e07a7197f9e73cb4493a。
