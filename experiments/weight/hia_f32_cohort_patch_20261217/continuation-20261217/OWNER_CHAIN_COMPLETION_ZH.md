# HIA F32 权重编辑：原生 owner 与 Campaign 链路完成记录

前次 480 次内核验证之外，本次恢复完全相同的 659 个 Rust 源文件、原依赖锁与资格协议，完成原生 owner 编译、seal 错误处理回归、15 次 owner 调用和一次 typed Campaign 的应用、拒绝、恢复。原生 owner SHA256：`1613149a428116d9c0b6e1ae87a5c61ddd43038578c643b5484f5b3c3d02d200`。

| 关卡 | 实际结果 | 范围 |
| --- | --- | --- |
| 659 文件恢复 | 全部长度与 SHA256 匹配 v2 冻结清单 | 没有修改已有 Rust 源码 |
| 原 owner 示例编译 | exit 0，336.206 秒 | Rust 1.95.0，离线锁定依赖、无默认 features |
| seal 失败与不完整 seal 回归 | 1 passed，0 failed，2,772 filtered out；编译与执行 221.741 秒 | 目标回归，不是全库测试 |
| 原 owner 资格 | 15 calls，exit 0 | 失败批次不发布新 artifact/journal；原生反向编辑精确恢复 |
| 原 typed Campaign 资格 | 7 安装拒绝；5 owner calls；1 gate call；1 slot | 128 固定 paired seeds、256 合成完整 episode、320 forwards、257 次 checkpoint parse |
| HIA gate 与恢复 | gate 返回 0；自动恢复字节等于原始 checkpoint | 同一绑定 HIA 内核执行正向与反向补丁 |

源冻结清单 SHA256：`34954f60e492c8ca3bbaeb1500a3f8280adc0f1f9017758b15a0ec3e3c784b44`。Cargo.lock SHA256：`1509860cac0e7f26e6a845edfec1c87ae3bd92380ecaa357457e5263e861d631`。构建后全部源文件再次校验无变化。科学随机数使用量、实际模型调用和生产服务修改均为零。

## 资源与真实失败

旧 ROG v3 launch 的历史执行结果无法恢复，针对其精确 request identity 创建了 `retired_unobserved` fence，阻止原请求未来迟到启动。这不证明历史上从未运行。独立只读观测确认当前无匹配本任务的编译进程且相关锁可获得。

ROG 与 AI395 可用内存不足原先 14 GiB admission 下限，未降低门槛。独立 desktop 目录使用私有 Cargo home/target。第一次依赖检查发现三个锁内 crate 缺失，在编译启动前退出；随后只获取锁定的官方 android_system_properties 0.1.6、bumpalo 3.20.3、pageant 0.2.3，逐一验证原 Cargo.lock checksum，没有升级依赖。

构建限制为两个 CPU、12 GiB cgroup 内存上限、10 GiB 地址空间上限和低调度优先级，编译与目标回归共用 900 秒窗口。仅本 crate 的 dev/test codegen-units 改为 16、opt-level 改为 0，debug 与增量编译关闭，依赖原优化设置不变。这是明确区分的研究配置，不是 release 构建资格。

首次 Campaign 执行真实失败于 NativeGate 初始化：包有 reference、qualification 和共享库，却遗漏现有 qualification 强制绑定的 `ndu_gate.hepta`。失败发生在 owner/gate 调用与 slot 创建之前，失败原件保留。

修复仅补齐已经 qualified 的原始 HIA 源码：2,140 字节，SHA256 `07b460178e53540626517488bbfa560bdf60bde3c42dd02cb88fcf5fa0cb1ff2`，与原 qualification 的 source pin 一致。补齐动作执行前另行冻结，使用新输出目录运行原资格脚本。没有改 gate、阈值、候选、tape 或原 source freeze。修复后单次 Campaign 用时 4.025 秒，通过全部预声明检查。

## 原始证据与边界

完整私有证据包含 146 个逐成员验证的文件，77,821 字节，SHA256 `3cf428a56945e4b5b7d77b07227cbd73ece77d95c84a55edf0ee735184d4b660`。包含构建输出、缺依赖与缺源失败、全部 owner 请求、journal、候选和恢复字节。公开摘要不替代原件。

原 owner 资格还验证同 request 重放保持 artifact identity、同 request 换 kernel 拒绝，以及新 owner 拒绝冒充旧 v4 实现、原 v4 二进制继续调解原请求。进程崩溃或输出不明仍须按原 request identity 查 journal、调解结果；本次未验证任何中断都能即时自动回滚。

完整 dev 主机双 features 的 fmt/check/clippy/nextest/release 未执行。Rust/Python 仍是外层 owner/evaluator，不能宣称已经实现全 HIA 的 Agent、内部电路解释器或最优编辑规划。

本记录闭合合成协议下的 owner→typed Campaign→HIA gate→same-kernel restore。真实 fit53 四张量、完整 episode 资格由另一个冻结协议继续。软件链通过不等于未知分布泛化、FullHX、交易收益或新鲜统计验收；F32 模型不能继承 FP64 reference 的全状态价值保证。
