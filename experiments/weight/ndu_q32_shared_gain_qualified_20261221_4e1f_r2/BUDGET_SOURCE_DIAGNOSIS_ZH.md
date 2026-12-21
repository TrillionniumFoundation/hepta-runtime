# R1 共享 deadline 的源码核对

这是已安装固定源码的只读解释，没有运行新的 HIA、VM、模型或基准。

## 原字节身份

安装文件与固定公开版本逐 SHA 一致：

| 文件 | 字节 | SHA-256 |
|---|---:|---|
| hia_agent_service.py | 93978 | 30c7a8ef473ac2f39e1a5c96f351218b4e45537a6750150d07a9287516297523 |
| hia_agent_runner.py | 10231 | c04c6418f497abc5a52e97da3ac4b557aada5d229c2e79ff3e3c2cce59cbd4bd |
| hia_agent_contract.py | 13745 | 003ec857b42ebc939e1c6261b8924a8f4781b9fff683fcf254442d3d83a8914b |

对应公开源码：[service](https://github.com/TrillionniumFoundation/Hepta/blob/321daf28ef230a532f0f382469a9f6fc4f4fa249/hepta/hia_agent_service.py)、[runner](https://github.com/TrillionniumFoundation/Hepta/blob/321daf28ef230a532f0f382469a9f6fc4f4fa249/hepta/hia_agent_runner.py)、[contract](https://github.com/TrillionniumFoundation/Hepta/blob/321daf28ef230a532f0f382469a9f6fc4f4fa249/hepta/hia_agent_contract.py)。执行器身份另由原 context/install/profile SHA 绑定，不能只凭仓库 HEAD 推断全部安装文件。

## 实际预算语义

service 的 evaluate 在两个 VM reference 完成后采样 native_started，并从 context 的 max_native_wall_ms 扣除已登记 native_ns。每次正常或 trap 子进程派发前再用同一 native_started 计算剩余阶段时间，并与整个 context 剩余时间取较小值。所有 baseline/candidate 正常批次和48个 trap 子进程共享此 deadline。

runner 从这个剩余量派生 CPU 硬限，并以剩余量控制 communicate timeout。TimeoutExpired 分支设置 timed_out、killpg 原进程组并回收；单纯 -9 不等于预算失败。原 R1 同时记录 budget_exceeded 和 -9，因而对应已核到的 timeout 分支。它没有提供 OOM 证据，也没有精确分解进程启动、装载、陷阱退出各层耗时。

服务最后把各 child 的 wall_ns 相加登记 native_ns；这与现场 phase 从 native_started 计算的 elapsed 不是同一采样边界。因此 child-wall 总和稍低于60000ms并不排除共享 phase deadline 已耗尽。

native artifact、build receipt 与 verification receipt 均绑定 context。R2 新 budget 必须创建新 context 并重新 verify/emit/encoding；复用的是原 Core，不是伪造新 context 的旧 receipt。R2发射产物完整SHA相同的门通过后，才执行唯一 evaluate。
