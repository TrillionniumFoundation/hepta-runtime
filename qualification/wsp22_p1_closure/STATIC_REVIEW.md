# Initial-terminal 候选的独立源级审查

审查对象是原 c6 pool 与已准备的三文件候选，不重建另一份机制。原全 CI 的 `many-hosts` 失败与后续诊断 `renew-refused` 失败分别保留；后者观察到 typed ENOENT、原 pidfd 已存在、原 `try_wait` 尚未报告终态，与短命 SSH `-G` 的退出窗口相符，但没有 kernel trace，不能把唯一内核根因说成已证明。

原来源：

- [Runtime c6 固定树](https://github.com/TrillionniumFoundation/hepta-runtime/tree/c6e41dde28bf828823ee10dca7d09a13af836209)
- [已准备候选与完整原计划](https://github.com/TrillionniumFoundation/heptatrader/tree/de3803536e112ebd4c6a7f567db6a0ed5c64c26e/research/weight_space_programming/native_ssh_initial_terminal_5177_v1)
- [原诊断的实际 custody](https://github.com/TrillionniumFoundation/heptatrader/commit/5686144241adb5dd162f28066bdde8bf66506ba4)
- [锁定 Tokio 1.53.3 的 Child 实现](https://github.com/tokio-rs/tokio/blob/tokio-1.53.3/tokio/src/process/mod.rs)，原 SHA256 `43beb73d468354cab1818b0043a9adafb37764b3b883b34455815ac2b4ec0cd8`。

## 准入与权限边界

新增等待必须同时满足：PID 非零；已有原 pidfd；尚无完整 identity；原 Child 的 `try_wait` 为 `Ok(false)`；原 identity 错误链包含真正 `std::io::Error` 的 `raw_os_error=ENOENT`。仅错误文案含 “os error 2” 不满足。已有完整 identity、矛盾、其它 errno、缺 pidfd、try_wait 错误或已报告终态都不进入该新分支。

符合条件时仍持有同一个原 Child 的互斥锁，只等待它的真实终态。不增加 `/proc` 采样，不替换 pidfd 或 numeric PID，不重发 SSH，不另造子进程。沿用原 deadline、cancel、pool stop；等待前、选择中与成功后均检查。成功只设置 terminal；identity 仍缺失、matches 仍 false、approved 仍 false，后续 caller 仍检查原退出状态与输出。这个分支没有授予未验证活进程权限。

原 proof 的 `terminal || matches` 本身没有重写；它对其它组合的既有行为不是本修复新证明的内容。新增边界不能被外推成整个 SSH 身份系统的形式安全证明。

## stdin 与结束语义

锁定 Tokio 的 `Child.wait` 会取走并关闭 stdin，而 `try_wait` 不这样做。调用方随后还要求原 stdin 存在；直接加入 wait 会引入新的 EOF/句柄错误。候选的 RAII 临时持有原 stdin，wait 期间 Child.stdin 为 None，在成功、错误、取消或 future drop 时恢复同一个句柄。stdout/stderr 不被替换或读取。

等待不通过信号制造自然退出。新测试的 `/usr/bin/false` 和 `/usr/bin/cat` 保留实际退出码、原 fd 与 payload；start_kill 只用于失败清理。若原子进程没有在原期限内结束，依然拒绝，不将未知状态写成成功。保留 stdin 可能使保守失败等待到原期限，这是有界代价。

## 计划验证与目前证据

13 新控制是 11 个 scripted-future 状态边界和 2 个真实 Child/stdin 句柄控制；它们之后才运行原 9 postspawn 与原父 fixture。scripted 控制不是对内核竞态的确定性注入。真实 stdin 控制不是完整 SSH 集成；原父 fixture 也不是全 19 门 CI。

源审查未发现新的活进程授权扩大。实际格式化差异仅涉及行布局、可选末尾逗号和 import 排序；未改新增 eligibility、等待顺序、取消/期限、原 cleanup ledger 或测试断言。该结论是逐项源读与固定 rustfmt 的结果，**不是类型检查或行为通过**。后续必须由新 ELF 执行预定 23 个目标，再据真实结果判定。
