# 已存 R3 / e6 与原始 R196 的两次原生互操作合同

沿用已审 METHOD_FOR_REVIEW_ZH.md 的三角色、完整 4×49 布局、两个保存 Fraction 和全部原件身份。原始参考只取 SHARED_PARAMETERS.f64le 的 word490..685；candidate 固定 B49 取 word441..489。这两个 B49 不同，不能把其已存非零范数贡献抹掉。两候选分别为原 R3 的原 F64 q0+B49，以及原 e6 的既存 F32 Q147 精确 F64 lift+B49；不生成或量化新候选。

## 准备语义

在一个单独且不可重播的宿主准备 key 中，每份实际 gzip 只做一次有界解压和一次 JSON 解析。压缩输入上限 192 KiB，解压输出上限 8 MiB；必须单一完整 member，无尾随数据，拒绝重复键、非有限数、错误 head 形状和布尔权重。一般 JSON 浮点使用现有 Python F64 解析，4 行中各 48 个 w2 后接各行 b2，保留负零位。整型权重另要求其 F64 转换精确；本互操作不宣称这一收紧后的解析器与任意旧 JSON 输入完全兼容。

解析出的两个完整头必须逐字等于已存的 q0/精确 lift 与固定 B49 拼接，并匹配旧完整头 SHA。e6 的 147 个 F32 字只验证其既存 F64 精确拓宽关系；实际 Q 没有新 RN32。准备的每次解压/解析、392 个头字、147 个 lift 字检查、2 个 cached scalar 编码分别记账。

期望完整输出只将旧 Fraction 精确编码到 2^-2148 格，不读取坐标求差、不做平方和。这个限制同时适用于后验参考；实际 native 的两次完整 196 维重核是新的原生算术工作，须如实计数。

## 固定 wire 与运行

每个 6528 B wire 按原已资格 ABI 包含 256 B header 和 196 个 32 B row。header 的六个 digest 绑定本合同、原 686 字容器、原 R196、实际 candidate gzip、解析的 candidate196 和完整 row body。原 kernel 不执行 SHA；宿主核全部原件 pin 与整 wire，重建 row 字节并核 metadata，之后只传三个不重叠 buffer。运行中不重解压模型，只核既存解析证据和固定原字。

唯一 key 为 wsp-full196-r4-original-artifact-interop-20261221-4f65-v1。顺序固定 R3、e6，只加载一次已有 50936 B ELF，SHA107fb9f351f9858162cc3024171357cc6322ced4006c85711c12e81a15595851。2 次 entry/return、6 次 fegetenv、2 次 fesetenv，0 assembler/emitter/linker。原 76-call key 和全部旧源不变。

两次都要求 status=0、完整 magic/count、within=1、所有 2048 B 输出等于冻结旧标量编码。保留每例三个 buffer 的完整前后原字（含 canary）、完整 FENV 快照、native output、durable intent/return 及父正常回收证据。首个不匹配停止；不得修复、换 R、调阈值、加例或自动重试。

资源沿用已审单核 CPU8、nice+15、worker RLIMIT_CPU=30s、1GiB AS、8MiB 文件上限，父 CPU10s/256MiB；45s fork wall、55s 外层 KILL 阈值。固定新 worker 不产生子进程，抽样 watchdog 若看到额外 descendant 即拒绝。抽样过程树不是 cgroup 的全时刻总量证明，原限制应保留。worker 完整严格 schema、正常 reap 和两组配对计数共同决定终态，缺失/畸形 RESULT 保留 unknown。

## 资格边界

本阶段是两个真实保存 artifact 的原字和原 R4 checker 互操作，不是收益、状态表示、owner/MCP 路由或生产准入。模型/head/Actor/DP/NDU/训练/solver/新候选/权重编辑均为 0；不读 Fresh6 或 H48 特征。源码、协议、SHA 和旧标量可公开；实际模型、head、wire 和完整私有证据不公开。只有根批准、旧 R4 后验 PASS 及本阶段独立输入/源码审查通过后，才能消费这 2 次 native key。
