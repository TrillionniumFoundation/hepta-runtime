# fit53 完整模型 HIA 编辑与恢复：运行前冻结

真实 Actor 尚未调用。私有完整协议 SHA256：`25e4b7bb4172eb2a9ef1ee96d3a0e5017741a979d46f6d5d71a14e67cfe44d7b`。36 个源与输入角色共 727,910 字节逐文件冻结；安装包 328,685 字节，SHA256 `bda69efa835994bb11fd919f0bed7081a55dc9add44a29d24526df756f67b4b5`。

## 完整模型

Safetensors 含 `network.w1[48,85]`、`network.b1[48]`、`network.w2[4,48]`、`network.b2[4]`，合计 4,324 个 F32 字、17,592 字节。每个 episode 从完整文件导入全部四张量，F32→FP64 后调用原 NumpyPolicy，不替换原 Actor 矩阵乘法。非网络 physics 模板固定。

基线 parentF32 SHA256：`f4ffb8bb33d261299accdef21610ab4b09f7e090848664e719a0dc91cad83bfa`；候选 v2F32 SHA256：`33408beb3050899eda03d4cf531ce9d1c8b1ff71b4c08432463a0384b8ec24fe`。一次补丁修改 w1 的 48 字、w2 的 192 字、b2 的 4 字，共 244 字。b1 仍从完整文件读入执行。半径由实际 F32 字节的 Fraction 精确平方和计算，选包住它的最小 2^-16 格点上界；全局为 `16399/32768`，不把近似浮点 norm 当成严格上界。

## 完整因果 episode

仅使用此前暴露的 old_00 public schedule，安装包不复制该 world 的 raw_laws 或参考价值。固定 seeds 0..127，偶数为原独立 truth transition 表，奇数为固定 learned deployment 表，各 64 对。

每对策略共用一条包含初始隐状态、六次 transition、六个 observation 与六个 failure 的外生 tape。将已存 binary64 概率精确转为有理数并规范化，以 SHA256 中点分位数选择类别。这是公开固定的软件 tape，不是连续随机源或 fresh 科学采样。Actor 只见原 public schedule 与因果 task state；观测仅在原 due_request 的到期时刻进入 successor。即使提前提交，也用真实 sign(X6) 标签评估。

从原 initial 经原 legal/first-argmax/due_request/successor 到 STOP 或 SUBMIT，最多七次决策。原 evaluate_terminal 计算正确性奖励减累计费用，不用 posterior 代替真实标签。隐藏 tape、决策与终点轨迹完整保留为私有证据，不传入 Actor。

## 额度、数值合同与失败处理

一个原 Campaign、一个候选 slot、128 pairs、256 episodes、最多 1,792 次原 Actor forward、257 次完整 parse、5 次 owner 和 1 次 HIA gate 调用。soft episode 90 秒、外层 180 秒、一个 CPU、1 GiB 内存，固定 CPU47、六个线程变量均为 1。

运行前独立绑定 desktop Python 3.12.3、NumPy 1.26.4、reference BLAS/LAPACK 3.12.0，以及 Python、NumPy core、BLAS、LAPACK、libm、libc、libgfortran、libgcc 与 loader 的实际二进制 SHA256。它与此前本地科学 profile 分开，不声明同一数值合同。

原 gate 源、二进制、Campaign ledger 和 owner 源保持原件。utility bounds [-2,1]、minimum gain 0、quantization scale 1000、family alpha bits 4。固定 schedule 的解析费用包络小于 3/4，为边界留出充分浮点余量。预计 gate 返回 0 并触发恢复，不根据结果改阈值或候选；gate 拒绝不证明候选有害。

v2F32 不继承相对 FP64 reference 的全状态价值保证。此资格不声称新模型质量改善、fresh 统计验收、FullHX 或实盘收益。失败保留原件，slot 不重置，不自动重跑 episode；owner 输出不明时按原 request identity 调解。
