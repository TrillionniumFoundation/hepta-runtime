# HCSN 真实训练检查点：动力学与读出层的四组交叉替换

研究日期：2026-12-20，America/New_York。此报告对应固定 private-ci 提交 `dd25ea192c1be82044066706d38d894f74865ee6` 中 HCSNQ001 的两个训练产物。它们与 Pocket4 当前 Laya/mmBERT 是不同计算图。

## 实测结论

**原始训练检查点与锚定训练检查点的动力学、读出层不能直接互换。** 两个完整模型分别得到 1,135/1,495 和 1,357/1,495 正确；交换一个组件后只有 295/1,495 和 394/1,495 正确。四组前向均通过质量守恒及数值检查。需要先检查两种内部表示的兼容性。

这 1,495 条是仓库已有 development 集，结果与标签已经暴露。交叉替换是新增干预，数据不是新增独立测试。两份原检查点均经过训练，全部 166 个参数字均不同，不能把 75.92% 到 90.77% 的原模型差异归因于一次无需训练的末层编辑。

| 动力学来源 | 读出来源 | 正确数 | 准确率 | 交叉熵 | Brier（类别平方差之和的行均值） |
| --- | --- | ---: | ---: | ---: | ---: |
| raw | raw | 1,135 | 75.9197% | 0.883198642 | 0.401072258 |
| raw | anchored | 295 | 19.7324% | 37.519741911 | 1.563921831 |
| anchored | raw | 394 | 26.3545% | 2.295226409 | 0.894452504 |
| anchored | anchored | 1,357 | 90.7692% | 0.281415416 | 0.140307341 |

原始与完整锚定模型之间有 360 条预测变化，锚定模型独有正确 263 条、原始模型独有正确 41 条。交叉组的表现说明共同适配的重要性；它不唯一识别某个组件的因果贡献，也不支持把差异线性分摊成“动力学贡献”和“读出贡献”。

## 实际计算图与权重位置

模型有 8 个 cell，每个 cell 有 40 个 active 概率格和 8 个 age 格。完整参数为 166 个 binary64 字：

| 零起始参数位置 | 数量 | 含义 |
| --- | ---: | --- |
| 0–19 | 20 | 下层四个 cell 的五维输入权重 |
| 20–27 | 8 | cell drive bias |
| 28–43 | 16 | 经 softplus 转换的 Call/Risk gain |
| 44–51 | 8 | 本 cell 旧边界反馈 |
| 52–67 | 16 | 下层到上层的旧边界消息权重 |
| 68–75 | 8 | 初始边界 logit |
| 76–155 | 80 | 八维特征到十类 logits 的读出矩阵 |
| 156–165 | 10 | 读出 bias |

所有 cell 同步读取旧边界向量，只有边界消息跨层。Call/Risk 观测留在本 cell 内，并通过 drive 影响目标边界、速度和后续概率状态；它们不是可以任意缩放再由末层逆缩放抵消的外部读出通道。最终八维特征是上层四个归一化边界的时间均值，以及四个最终归一化边界。

四组固定干预只交换参数 `0..76` 或 `76..166`，头部、模型常数和所有输入保持相同。每条输入八段，每段重复十次，共 80 个 law step；读出使用同一个第一最大值约定。

## 功能核验与保存范围

本次实际完成 5,980 个完整 forward、478,400 个 law step，0 次拟合、梯度更新或随机采样。同一动力学的两组各有 1,495/1,495 行完整状态、八维特征和事件数逐字相等。最大质量误差均为 `3.3306690738754696e-15`，最小概率为 0。

raw/raw 与仓库原 Torch F32 logits 比较，最大误差 `2.0798746762640263e-5`，RMS `3.003749288207244e-6`；anchored/anchored 分别为 `1.210438408669745e-4` 和 `2.3288104643926707e-5`。两者 argmax 均有 0 个不一致。交叉组没有原 Torch reference；结果里的 `reference_evaluated=false` 必须随数值一起解读，默认零不是已测零误差。

所有 1,495×4 组的八维特征和十类 logits 已保存为 862,639 字节二进制，SHA-256 `a4d55f63304c9115fcb510b9ebe6b224ff076fde54b6d0f4cb7d4cd96bfe1e2b`。后续可在不重复动力学前向的情况下诊断特征几何、构造末层编辑，再用固定的新检查点重载核验。

## 失败历史与实际成本

R1 在 `rustc -Vv` 的原 10 秒 wall 截止处退出，编译器子进程 CPU 约 0.0316 秒；没有产生模型 forward。这个失败保留原终态，不能当成数值失败，也不能认定已查明操作系统原因。

R2 保持两份 Rust 科学源码和五个数字输入逐字不变，另冻结了 owner 层变更：移除单个 CPU 0 亲和限制，保留原一核心 CPU 配额；版本检查上限改为 30 秒、build 上限 60 秒，科学前向上限仍为 90 秒。它是单独的新事件，不是 R1 的自动重试。

R2 owner 与已回收子进程 CPU 合计 `5.603904852` 秒、wall `8.047452151` 秒，其中编译 CPU `1.576173` 秒，科学程序 CPU `3.730892` 秒。独立 outer wrapper CPU `0.017783824` 秒、归档前 wall `8.189623024` 秒；这些 wall 范围重叠，不应相加成总运行时。归档压缩、网络、Agent 推理及上游训练不包含在上述科学程序成本中。

完整包为 2,351,303 字节，56 个成员，SHA-256 `fe162c168a15590c64ba7c249074efb463862fcdca64800c3a6f0eb5c60ba7b1`；本地 ZIP CRC、53 个 manifest leaf 的尺寸与 SHA 均已核对。原失败包 485,118 字节，SHA-256 `d68b3b3bc95b2615a9cc47d1d5843c349bd3f77ac79e850fdd96c9fe526a7acf`。完整私有证据及先行协议分别保存 Library。

## 下一项可检验问题

设 raw 特征为 φ_R，anchored 特征为 φ_A，锚定读出为 W_A、b_A。固定动力学后可拟合仿射匹配 `φ_R T+t≈φ_A`，再折叠为 `W_new=T W_A`、`b_new=t W_A+b_A`。给定配对特征，这个线性最小二乘问题有闭式解；这是已有 model stitching 思路的应用，不是新的无数据权重理解算法。

若某行特征残差为 r，类别 c 与 j 的 logit 差误差不超过 `||r||₂ ||W_A[:,c]−W_A[:,j]||₂`。因此需要检查沿类别差方向的误差和实际 margin，而不能只看总体特征 MSE。大读出范数可能放大小的表示残差。

后续预定比较闭式仿射匹配、仅逐坐标匹配、配对置乱控制、同一特征 MSE 目标下固定步数梯度，以及同样拟合行上的有标签末层训练。旧 development 的交叉拟合仍只是诊断；不能由重新分折制造未暴露测试。teacher 的训练与特征提取成本也必须保留，不得把闭式小头成本称为整个能力的训练成本。

## 来源

- [固定 HCSN 源码](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/dd25ea192c1be82044066706d38d894f74865ee6/codex-rs/hepta-neuron/src/hcsn_qvi.rs)。
- [固定训练产物目录](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/dd25ea192c1be82044066706d38d894f74865ee6/codex-rs/hepta-neuron/fixtures/hcsn_qvi)。
- Csiszárik et al., *Similarity and Matching of Neural Network Representations*, NeurIPS 2021：闭式最小二乘拼接与任务训练拼接的比较，见[论文](https://proceedings.neurips.cc/paper_files/paper/2021/file/2cb274e6ce940f47beb8011d8ecb1462-Paper.pdf)。
- Chen et al., *Transferring Linear Features Across Language Models With Model Stitching*, NeurIPS 2025：学习仿射匹配并转移线性特征，实际使用 Adam；见[论文](https://proceedings.nips.cc/paper_files/paper/2025/file/4569a868e7aa891248832ec08445d071-Paper-Conference.pdf)。
