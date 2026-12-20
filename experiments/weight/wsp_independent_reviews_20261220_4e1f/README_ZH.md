# 独立读回：Fresh16 R4 准备与 common-terminal 原生资格

本目录记录两项独立审阅。新增科学调用全部为 0；没有重新生成 Fresh16 世界，也没有重复编译或调用已合格的 HIA kernel。

## Fresh16 R4：只读执行前审阅

11 个 source、47 个 input、10 个已声明数值镜像的实际文件大小和 SHA 全部通过。四个候选保持原字节；旧 LP 事件 accepted=false 与同一候选独立验证 accepted=true 分开保留。

相对已审版本，evaluate 的 main AST 完全相同；只把输出上限从 1 GiB 收紧至 256 MiB，supervisor 同步收紧文件及最终输出断言。新分析监督脚本等待真实 child exit 后计量，覆盖子进程最后 Evidence 写入；监督者自身成本止于回执准备。启动空间门仍为 2 GiB。

在 2026-12-20 11:37:49 America/New_York 的本次观察，run/launch/analysis 标记均不存在。该时间点协议仍为 PENDING，之后的 root 最终签发、Library 准备保全和唯一运行是另外事件。本目录不把准备核验当作 fresh 模拟结果。

16 字节 seed 的无符号 big-endian/PCG64、4080 全字符串历史排除、同批重复保留、所有16 world 在 Actor 前冻结、原完整 Actor/两 law/exact DP、四臂及 parent/reference 端点均不变。LP−R3 是预先冻结的 exact-output 后处理，不再 forward/DP。world 是样本单位，两个 law 和所有 state 不能当独立样本增大 n。

## Common-terminal：原执行证据核验

原准备 commit 为 `533ac8e59e0734cdf47283b2870ca20962b54ce6`，原执行 commit 为 `818af98c1c2d1bf4d707b254f991ddac20853739`。原工具 session 54095 exit 0，与归档 launcher/worker 完整匹配。802549 字节的完整归档中 309/309 文件 SHA 一致；全部 19 有效输出及 5 拒绝输出通过字节核验。

原执行为 2 次机器码 emit（包含 wrapper 内部一次）、1 次实际链接、1 次加载及24次目标调用。此处没有重放该执行。原保留的24组完整32字节 fenv 前/后/恢复快照全部一致；本次仅比较已留存字节，不补做 FFI，不证明任意输入或设备的 fenv 行为。

固定24个合成功能案例不构成全输入证明、Safe Core SMT 覆盖或真实模型质量证据。共同终端偏置 c 是新结构消融。原任务本身采用 STOP=0、SUBMIT_0=1−2p、SUBMIT_1=2p−1；已支付费用是状态的共同常数，因此 c 不能解释为原任务遗漏费用的补回。该资格没有执行实际 Actor/NDU 权重编辑或生产晋升。

## 文件

- `FRESH16_R4_REVIEW_PUBLIC.json`：准备状态、源身份、预算、固定候选和方法边界。
- `COMMON_INTERVAL_READBACK_PUBLIC.json`：原执行与本次读回的区分、归档/ELF/回执身份、功能事实与成本。
- `verify_saved_evidence.py`：本次实际运行过的原读回脚本，字节不改，SHA `0cdb66b3a248f8550173aadfade5c76d69ed9f38780b537a270f66e9f1185864`。
- `READBACK_SCRIPT_METHOD_ZH.md`：原脚本的输入、检查方法和无科学执行范围。
- `PUBLIC_MANIFEST.json`：本目录除清单自身外的完整文件身份。

私有设备状态回执、checkpoint字节、hidden/labels及本地设备路径不随本摘要发布。原完整证据与报告已在授权 Library 保全。
