# 固定 H49 原生岭回归求解核

本增量把已资格 HIA LDLᵀ 派生为 **49 × 49、单 RHS**，供 Hepta Neuron Q147 三个 action、raw/aligned 两类目标的六个固定线性系统使用。它验证原生解析解与实际 F32 参数身份；候选采用仍由上游完整模型 guard 和固定世界价值验证决定。

**当前：原生资格 26/26 通过，两个 synthetic 完整 Q147 写回均逐字相同；真实六例尚未读取或执行。** `ACTUAL_SIX_PROTOCOL.json` 已冻结，须等待上游全候选冻结及 root 独审其 manifest SHA 才执行。这里的 synthetic 数字不是模型质量结果。

## 固定算法和边界

每个系统为 `M D = G`，M 是 F64 `(49,49)`，G 是 F64 `(49,1)`；坐标为48个 hidden，最后一个 bias。上游固定 λ=0.001、η=1.0；各 action 有独立 legal-row 加权 Gram，同 action 的两个目标共享 M。本核只接收 M/G，不重建 masks，不修改输入。

上游在真实 fit 前固定 `Graw = Phi.T @ (w[:,None] * Phi)`、`Gcanonical = 0.5 * (Graw + Graw.T)`、`M = Gcanonical + λ I`，并保存原始反对称舍入差与相关哈希。**本核要求数值精确对称，正零与负零等价，不做对称化。** 上游直接 full-batch J、canonical quadratic 与 Torch 梯度的有限精度路径不必逐位相同，由上游另报差异。

算法固定顺序执行 LDLᵀ、前代、正 pivot 除法和回代，不使用开方。加乘使用既有 research F64 RN-even 指令，除法复用33核已资格的整数实现。NumPy/Python/Fraction 只作独立核验，原生解不调用外部 solver。

| ABI | 固定值 |
| --- | --- |
| 唯一 foreign-buffer 导出 | `hia_ridge49_ldlt_v1` |
| 输入 / scratch / 输出字节 | 19,664 / 19,608 / 456 |
| header | 8个 little-endian u64，64字节 |
| 成功输出 | 49个 F64，最后设置 DONE |
| compiler/profile | 同一52文件编译器，`hepta.hia.program.fp64_words_research.v1` |

调用方须提供有效且互不重叠的缓冲区。harness 使用独立映射并把输入页设为只读。`finite_positive_divide_rne`、`ldlt_numerator`、`triangular_numerator` 带真实 borrowed readbuf，是内部辅助函数，依赖有效索引、有限操作数、正 pivot 或已初始化 scratch；不得单独当作外部 wire 接口。构建严格验证只有 wrapper 被导出。

wrapper 在任何 scratch 写入前检查全部长度、header、M/G 有限性及 M 对称性；之后拒绝非正 pivot 或非有限中间值。全部算术成功后才发布输出，已测试的所有拒绝路径均保持输出原字节；scratch 可含失败前诊断状态。这不等于进程崩溃时的持久事务原子性。

## Synthetic 资格

`qualification_attempt1/RESULT.json` 共26次调用，11成功、15拒绝。六个 masked 系统使用不同 legal masks、world/law 分组等权及两种目标；另测 identity49、rank-3加ridge、空legal mask加ridge、宽范围dyadic diagonal和异号零对称。synthetic Gram 的下三角镜像是预定资格构造，真实 M 不走该路径。

拒绝项包含旧 N=33 / RHS=7、reserved字段、三个缓冲区的长短边界、末尾非有限、不对称、非正pivot及算术溢出。每次核对完整映射页/canary、只读输入、完整u64返回，交替请求 MXCSR `0x1f80`/`0xffc0`，检查保持与恢复。

| 结果 | 数值 |
| --- | ---: |
| 原生调用通过 | 26 / 26 |
| 成功 / 拒绝 | 11 / 15 |
| 最大 scaled backward error∞ | 5.833614021277584e−17 |
| 最大相对 NumPy 解误差∞ | 7.334646345642546e−12 |
| 预定阈值 | backward≤5e−13；relative≤2e−9 |
| raw/aligned完整Q147 F32不同字数 | 0 / 0 |
| 原生CPU合计 | 25,098,050 ns |
| 资格主进程CPU / wall | 737,273,708 / 886,973,134 ns |
| 编译子进程CPU | 0.115189 s |

F32 经官方 `safetensors.numpy.save_file/load_file` 实存重载。另有5个manifest/文件绑定检查及13个数组parser检查，不调用原生核、不读真实数据。首个49编译/执行尝试成功，无49失败attempt；原33源码不变，完整除法suite未重复，原资格结果SHA绑定在本结果中。

## 真实六例冻结方法

协议在真实数据读取前固定所有 Python 源哈希、六例范围、λ/η、数值阈值与允许文件。执行必须显式提供 root 审核的 `CANDIDATES_FROZEN.json` SHA。每个NPZ固定键为 `m/g/parent_f32/numpy_delta_f64/numpy_endpoint_f32/eta_f64`；`FULL_Q147.npz` 提供parent/raw/aligned三个F32 `(3,49)` 数组，另核对两个实际保存的 `Q147.f32le`。NPZ禁止pickle，并限制成员、大小、dtype、shape和有限性。

使用同一已资格ELF，先对照独立Python/Fraction顺序参考，再对照已保存的NumPy Cholesky解及独立 `np.linalg.solve`。按 `F32(F64(parent)+D)` 写回，重载全部147字。**任何一个F32字不同都保留并报告，不可借用原候选质量分数。** `passed=true`仅指固定数值协议完成，另单列 `all_six_native_f32_match_frozen`；相同也仅建立参数身份，不代表原guard或价值采用条件通过。

仅读全局候选manifest、六NPZ、full-Q NPZ、两实际Q147参数文件。不读audit/test或原始世界，不运行模型前向、不重训、不修改上游。完整模型guard仍由上游承担。

## 复现和证据

`qualify_ridge49.py` 构建与执行资格；`qualify_input_contract.py` 仅验证synthetic文件接口；`actual_six49.py prepare` 冻结一次性协议，`execute --run ... --manifest-sha256 ... --output ...` 执行真实比较。输出目录须新建，失败尝试保留。

依赖任务留存并由哈希绑定的compiler、原生行qualifier及Python/NumPy/safetensors环境，实际路径保存在 `native_harness.py`。没有改compiler gate或生产profile。ELF SHA为 `ba354b107ea6f21752d02da551b62e291efe008177fa3e1484e80c9a7ad9b985`；HIA SHA为 `a103ccf211744ca293a44e690013b8cc91fd7a47c26a220a53b8ca1012f95780`。

公开子集含源码、HIA、协议及资格汇总；完整私有包待真实六例完成后保存全部输入/输出页、预期页、scratch、canary、输入闭包和成本。已列CPU不包括agent推理、审核或未计时文件整理成本。
