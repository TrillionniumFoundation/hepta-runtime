# HIA NDU 原生质量门：恢复与独立再资格

本目录实现固定 128 原子 law 的保守 NDU 比较门。HIA 内核直接读取 baseline 与 candidate 的 **256 个 binary64 原始字**，自行检查取值域、量化、累加二阶矩、计算整数平方根并返回质量方向。新的 ROG 独立离线资格已通过 **52 次 Core VM 对照与 55 次 native 调用**。

**当前有效记录为 `rog_r2/ROG_REQUALIFICATION_RESULT.json`。installed HIA v9 原 source 请求仍为 UNKNOWN；离线通过不代表 installed worker、模型 owner、线上采纳或回滚已经通过。**

## 1. 恢复与运行身份

执行环境重启丢失了原 `/tmp/wsp-bd7197/...` 目录。原 48 个文件的路径、长度与 SHA-256 仍保存在 `ORIGINAL_FILE_META.json`。源码与可确定性恢复的文件逐项比对原哈希；只有字节完全一致才计为准确恢复。原完整 native 报告和部分原始日志无法找回，未用新结果冒充它们。

`ARTIFACT_MANIFEST.json` 与 `CAPABILITY_EVIDENCE.json` 是**按原 SHA 保留的历史文件**，其旧路径、旧报告哈希和旧执行叙述不构成当前完整性证明。当前状态以 `RECOVERY_MANIFEST.json` 为准。原 native 55 次执行只作历史观察；原 `OFFLINE_NATIVE_RESULT.json` 的 SHA 为 `358efd4e7caa2ccaf40526e55d1d761b3225fe5523a895869aad87baf04e21a6`，该文件未恢复。

| 记录 | 结果 |
|---|---|
| R1 | job `1a2cb9197bb-13a23-3431`，exit 1。law 路径缺少 `/recovery`，在 native 执行之前失败；失败报告保留在 `rog_r1/`。 |
| R2 | job `1a2cb935c26-13a23-3460`，稳定 key `wsp-bd7197-native-independent-rog-requalification-r2`，终态 `succeeded`，exit 0。 |
| R2 run_id | `rog-bd7197-20261231-r2` |
| R2 结果 SHA-256 | `3e50b403f3497c838504a23190f369363f1835d6e4b49117d28033cd1fe87071` |
| 总耗时 | 8.48668822098989 秒，含 host 检查、构建与有限资格；不是模型速度基准。 |
| 资源请求 | CPUQuota 25%，MemoryMax 536870912 字节，nice 19，timeout 180 秒；未使用 GPU。 |
| 新模型工作 | 0 次前向、0 个新候选、0 个训练步骤、0 次采纳。复用已有实验导出的 law。 |

ROG 的路径保留 `requalification_r1/rog_r2`，新产物 basename 保留 `_rog_r1`。这来自已执行脚本中的固定名称；有效身份由 R2 报告、目录和 durable job 共同限定，未事后重命名、重写原始数值结果。

公开 `ROG_EXECUTION_RECEIPTS.json` 是字段白名单投影，省略服务启动 nonce 和嵌套 raw text。完整私有回执保存在 ROG 的 `/home/qian-qi/wsp-native-recovery-bd7197/private-receipts/ROG_EXECUTION_RECEIPTS_RAW.json`。公开投影不修改原始私有证据、源码、law、数值报告或构建报告。

## 2. 数学目标与适用域

每个 law 有 128 个等概率终值，当前数据由 64 个 image 和 64 个 speech 终值组成：

```text
F(Y) = mean(Y) - 0.1 * (sqrt(1 + population_variance(Y)) - 1).
g(U) = 1.02*U + 0.005*log(cosh U) = F.
g'(U) = 1.02 + 0.005*tanh U ∈ (1.015, 1.025).
```

因此 U 与 F 的次序相同。内核无需计算浮点 sqrt 或反解 U。这里的终值来自既有 HCSN decoder 离线质量变换，**不是交易 PnL**。

资格范围限定为固定 N=128、均匀概率、风险系数 0.1、population variance、有限 binary64 输入与 `-2.25 ≤ Y ≤ -0.25`。其他原子数、概率、取值域或目标参数需要另行证明和资格。

### 2.1 原生整数计算

令 Q=65536，a=-Y，q=round_half_up(a*Q)。内核验证 raw word 的符号和幅度：

```text
0x3fd0000000000000 ≤ magnitude ≤ 0x4002000000000000
exp = magnitude >> 52
shift = 1059 - exp                         # 35..38
sig = (1 << 52) | (magnitude & ((1 << 52) - 1))
q = (sig + (1 << (shift - 1))) >> shift
```

单原子的误差满足 `|Y - (-q/Q)| ≤ 2^-17`。对每个 law，内核计算：

```text
S = Σ q
T = Σ q²
A = (128*65536)² + 128*T - S²
r = floor(sqrt A)
C = 10*S + r
D = 10*128*65536 = 83886080
```

方差上界给出 A≤2^47；中间量 `128*T + 2^46 < 2^49`，所有运算在 u64 范围内。整数平方根用 24 轮二分，初始 lo=0、hi=2^24，`mid² <= A` 时更新 lo，包含等号。

量化后的目标位于：

```text
0.1 - (C+1)/D ≤ Fq ≤ 0.1 - C/D.
```

host 给 native 的输入只有原始 law 字节和输出 buffer；没有把 C、平方根或排序答案预计算后塞入 native。

### 2.2 阈值 1281 的证明

在上述有界域内：

```text
∂F/∂Yi = (1/128) * (1 - 0.1*(Yi-mean(Y))/sqrt(1+var(Y))) > 0
Σi ∂F/∂Yi = 1.
```

所以 F 对 sup norm 是 1-Lipschitz。两个 law 的量化差值误差不超过 `2^-16 = 1280/D`；整数平方根区间再贡献 `1/D`。令 `J=Cbaseline-Ccandidate`，真实差值满足：

```text
(J-1281)/D ≤ Fcandidate-Fbaseline ≤ (J+1281)/D.
```

| 返回值 | 条件 | 含义 |
|---|---|---|
| 1 | `Cbaseline ≥ Ccandidate+1282` | 严格改善，ΔF≥1/D，故 ΔU≥1/(1.025D)>1e-8。 |
| 2 | `Ccandidate ≥ Cbaseline+1282` | 对称的严格下降保证。 |
| 0 | 其余合法输入 | 不确定，不能自动接受。 |
| 3 | 长度或数值域检查失败 | 无效输入，不作质量断言。 |

源码先比较 C，再只在已知非负的分支减法，避免 u64 下溢。此门有保守的不确定区，不是所有候选的精确排序器。

## 3. 源码与 ABI

| 文件 | 作用 | SHA-256 |
|---|---|---|
| `ndu128_q16.hepta` | v9 内部计算，readbuf→u64 | `3ae3b117c4e7add378b9e89f95d0ef47a2b7c36588100532e49f04752280cc56` |
| `ndu128_q16_buffers_v9.hepta` | v9 借用 buffer 包装，(readbuf,mutbuf)→u32 | `e16b7a9d6d4b474f84e37b496563e449b0d67bdf402d928c7a7b7119ca9a0fce` |
| `ndu128_q16_buffers_v8.hepta` | 固定离线编译器支持的逐字节 load/store 版本 | `b139300e4ac021a6c215145cbe20cd5de9db450bd82f7aadd3d4462ce01a35b9` |

三份源码与原清单完全一致。v8 版本保持相同整数数学计算，只显式展开多字节内存操作。installed 的最新 v9 能力记录在 `LIVE_HIA_MANIFEST.json`；选择 v8 仅因为本次固定离线工具链的版本边界，不意味着 installed 默认仍是 v8。

外部入口 `ndu128_q16_buffers`：

- src 恰好 2048 字节：baseline 的 128 个 f64le，然后 candidate 的 128 个 f64le。
- dst 恰好 8 字节，写入 little-endian u64：`status | (Cbaseline<<2) | (Ccandidate<<30)`。
- Core 返回 u32；宿主 ctypes 接收 ABI u64，高 32 位为 ABI 状态，低 32 位为 Core 状态。正常执行要求 ABI 状态 0。

资格逐例确认 source 不变、destination 前后各 16 字节 canary 不变；额外长度 0、7、9 的输出 buffer 均返回状态 3 并保持填充值。有限 canary 检查不证明所有外部指针安全；调用者仍须满足有效分配、长度和借用互斥约束。

## 4. 固定工具链与新构建

使用 ROG 上已存在、tracked 文件干净的目录：

```text
/home/qian-qi/chain-v48-849732-hepta-f33d8da-r1
commit: f33d8da316de8fdf27b504371f1a5310997ff548
hepta/hia_program_native.py SHA:
84f0ac31384218c0e9f3f0adb41f5551ce3aa6cf84ebec3a5eb70416a021d81a
```

流程为 HIA assembly→验证过的 Core→直接 x86-64 machine emitter→ELF object→外部链接器。报告明确 `c_codegen_used=false`、`llvm_codegen_used=false`、`fallback_used=false`；gcc-15 仅链接生成的 object。

| 产物 | SHA-256 | 恢复状态 |
|---|---|---|
| 新 Core | `81094f5067dfdd1f38be12274eac389efe499583b34bab482385732577f64ac0` | 与原 Core 字节哈希相同。 |
| 新 object | `a58ef0dddf57fb9bcabe5d69929233bf12996df1e32e1b9241163b1582d62796` | 与原 object 字节哈希相同。 |
| 新共享库 | `d8726d7afd7fe1229256515c1bbd7b26dc25f9449fb78e0b3a355300c2d138cf` | 23384 字节，新产物；不等于原共享库。 |

完整命令、链接驱动版本/哈希、导出符号、ABI 假设和导入模块哈希保存在 R2 构建与资格报告。构建报告中的“尚未执行”字段描述构建阶段；实际执行证据在资格报告中，没有事后改写构建记录。

## 5. 真实 law 和独立 oracle

`inputs/FINITE_LAWS.json` 为现有候选的只读导出，共 148769 字节，SHA-256：

```text
448c22b723bedcd18fb0b73aa71aeb63f455d41b8104582b98ba438342c4fc50
```

36 份 law 包含 train / validation / test 三个 split，每个 split 有 baseline self comparison、silence 和原有 10 个候选。文件含逐例 values、原有 F/U、parent_case_id 与 f64le SHA。本次没有再次训练、拟合、筛选候选或执行模型。

参考层区分：

1. `ndu128_reference.py` 使用 Fraction.from_float 将每个 binary64 精确转成有理数，并通过符号安全的平方比较判断 F 的精确次序。
2. `q16_gate.py` 为同一整数规则给出 host oracle、packed 结果和差值区间。
3. Decimal100 检查实际差值落入证明的区间，并核对原有 F/U 的方向一致性。

| split | 精确改善 | 精确下降 | 精确相等 | Q16 改善 | Q16 下降 | Q16 不确定 |
|---|---:|---:|---:|---:|---:|---:|
| train | 9 | 2 | 1 | 9 | 1 | 2 |
| validation | 9 | 2 | 1 | 9 | 1 | 2 |
| test | 9 | 2 | 1 | 9 | 1 | 2 |
| 总计 | 27 | 6 | 3 | 27 | 3 | 6 |

**27 次改善含三个 silence 对照，不是 27 个新权重编辑，更不是可采纳交易策略。** 三个 random_1pct 的微小下降进入不确定区；三个 random_10pct 明确下降；三个 baseline self comparison 不确定。所有明确判断与精确 oracle 一致。

实际执行范围：

- 36 个真实 law 比较与 16 个控制，共 52 个 Core VM/native 配对。
- 逐例核对返回状态、packed 输出、输入与输出 SHA。
- 另做三个错误输出长度 native 控制，合计 55 次 native 调用。
- 16 个控制覆盖恒等/增/减常量、门限两侧、域端点、最大总体方差、正数、NaN、Inf、域外输入与输入长度 0、2047、2049。
- host 侧另有 16 个量化边界样例和 135 个整数平方根样例；这些不计作 native 调用次数。

这是对固定内核、真实输入和有限控制的资格，不是所有 HIA 程序的 lowering refinement 证明，也不替代更大 held-out 模型质量实验。

## 6. installed 请求阻塞保持原状

原 source 身份：

```text
host: x230
request key: ndu128-q16-bd7197/v1/source
job: 1a2cb71feb0-13a23-308f
request SHA:
07049d4c9d7f9f5261ba0d9a64d9f76c893eb76833adb58bce4dce7ac3bd097f
```

相同身份两次观察均 UNKNOWN。按原 job 查询终态时，remote helper 在 private_job_directory 报 FileNotFoundError，证据见 `HIA_SOURCE_STATUS.json`。未改 key 重发、未修改 profile/权限/环境选择器，未调用 installed candidate/verify/emit/evaluate 绕过此状态。

本次使用独立 offline 入口，不能给丢失的服务作业补写成功终态。installed 路径的恢复和资格仍未闭合。

## 7. 复核与复跑

先读当前 `RECOVERY_MANIFEST.json`、完整 R2 数值报告、R2 构建报告和公开服务回执。原 48 项清单说明原始证据身份；中间 `SOURCE_BACKUP_MANIFEST.json`、`ROG_EXPORT_MANIFEST.json` 仅说明当时的传输集合。

`requalify_rog_v2.py` 使用 create-only 输出；已有 rog_r2 会拒绝覆盖。复跑时在新的独立目录复制以下文件：

```text
requalify_rog_v2.py
q16_gate.py
ndu128_reference.py
qualify_q16.py
qualify_offline_native.py
ndu128_q16_buffers_v8.hepta
ndu128_q16_buffers_v9.hepta
ORIGINAL_FILE_META.json
```

然后在具备固定 commit、Python 标准库和链接器的 Linux x86-64 主机执行：

```bash
/usr/bin/python3 -B /absolute/new-run/requalify_rog_v2.py \
  --toolchain /absolute/clean/hepta-f33d8da-checkout \
  --laws /absolute/path/to/inputs/FINITE_LAWS.json
```

脚本检查 toolchain HEAD、tracked clean、源码/law/逐例 f64le/workload SHA，且失败也保存报告。不安装 torch/NumPy，不联网下载，不训练模型。再次执行必须分配新的真实操作身份，并将外部身份记录与此次 R2 区分。

## 8. 尚未完成的更大系统

此内核可复用为真实候选的有限域原生质量门。完整自主 Weight-Space Programming 仍需权重缺陷定位、机制相关的编辑提议、编辑幅度/结构约束、held-out 与分布外质量控制、checkpoint owner、实际采纳/回滚、installed 服务资格，以及状态表示、First-Passage/Reset、Call/Put、Belief、Continuation Q 等机制的独立实验。

本目录仅关闭限定范围内“真实终值 raw buffer→保守 NDU 比较”的离线 native 可执行性问题，不宣称上述模型研究与工程 blocker 全部闭合。

