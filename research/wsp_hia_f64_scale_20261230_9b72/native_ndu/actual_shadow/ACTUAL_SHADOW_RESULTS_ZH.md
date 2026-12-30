# 实际 G 终值的原生 NDU shadow：唯一运行结果

日期：2026-12-30。主代理审查完整源码和冻结协议后，在全新 `run_v1` 执行唯一 120 次调用，原 exec 终态为 exit 0。独立审计随后通过，没有新增原生调用、模型 forward、梯度、checkpoint 读取或参数写入。

## 实际结果

矩阵完整覆盖四个实际 checkpoint、五组数据、六种候选，每个候选都与同组 `unchanged` 比较。原生返回与冻结前独立实数 oracle **120/120 一致**，没有按改善符号选例或补跑。

| 原生关系 | 数量 | 解释 |
|---|---:|---|
| Core 1 | 102（85%） | 逐坐标不降且至少一项提高，固定 NDU 严格提高的充分条件成立 |
| Core 2 | 18（15%） | 至少一项下降，本充分判据不决定完整 NDU 方向 |
| Core 0、域/长度错误、ABI 错误 | 0 | 本次实际终值均满足输入合同 |

完整固定 NDU 的 Q128 差区间在 **120 对中全部严格为正**。保存的 `NONDEGRADING=120` 因而可在这一固定对象上进一步读作严格提高，但不改变 Core 2 的接口语义。18 个存在局部下降的候选，其完整 NDU 仍提高，把状态 2 自动当作退化会误判。

| 数据组 | 状态 1 | 状态 2 | 总数 |
|---|---:|---:|---:|
| train | 22 | 2 | 24 |
| validation | 24 | 0 | 24 |
| test | 24 | 0 | 24 |
| lineage_unseen | 16 | 8 | 24 |
| external | 16 | 8 | 24 |

| 候选 | 状态 1 | 状态 2 | 总数 |
|---|---:|---:|---:|
| zero | 18 | 2 | 20 |
| constant | 20 | 0 | 20 |
| direct | 16 | 4 | 20 |
| GD128 | 16 | 4 | 20 |
| GD512 | 16 | 4 | 20 |
| permuted | 16 | 4 | 20 |

这里的比较基准仅为原始 unchanged。zero、constant 和 permuted 控制也在矩阵中；本结果不证明 direct 优于这些控制，不证明优于传统训练，也不证明自主找到了语义电路修复。方法间完整质量比较应引用 G 报告，本桥没有改变 G 的任何候选或实验规则。

## 来源与独立精确复核

每个输入的前 64 字来自原 ARM image marginal，后 64 字来自 G 实际完整 Predictor 的 speech 终值；比较双方的 image 字节相同。train 用原 `final_train`，validation/test 用对应记录，lineage/external 沿用原 TEST image marginal。后两组不被描述成新配对的多模态样本。

独审核对了全部 41 份具名来源和四个 ARM 身份。24 个候选 runtime generation 根据父 generation、参数 payload SHA 和全部参数身份重算一致。G 保留的 24 次参数恢复、五组完整输出恢复及 960 次恢复 batch 均得到绑定；没有重新执行恢复 forward。

20 个 unchanged 加 120 个候选，共 **140 个完整终值记录**，重新检查 image anchor、speech tensor identity 和 128 字完整 SHA。独立数学重算用 Fraction、中心化方差和 isqrt 的 Q128 包围，与 bridge 的二阶矩差/整数二分实现不同；全部均值、总体方差、目标区间及相对 unchanged 差区间完全一致。102 个逐坐标占优案例的严格正下界也一致。

## 事件与只读内存

360 条事件恰好组成 120 组 `dispatch → native_return → verified`，顺序、索引、冻结 case 和结果行完全一致。原始 u64 返回在断言前持久化，verified 没有替换或改写返回。

每次调用有两个独立 1088 字节 owner，包含 1024 字节输入和前后 canary。全部 240 个 owner 的调用前后 SHA 相同，并与独审按真实终值和 canary 重建的预期 owner SHA 完全一致；实际 runner 的完整逐字节比较也全部通过。原始 postcall 内存快照没有另存，独审没有声称重新读取已释放内存，而是核对实际记录与重建的完整字节身份。

原结果、事件、协议和具名来源经复核保持不变。公共协议、结果和事件的结构检查确认没有绝对来源路径或 image_Y/speech_Y 原始数组。

## 实际成本

| 指标 | 记录 |
|---|---:|
| 完整唯一运行 wall | 0.839478804 秒 |
| 完整唯一运行 CPU | 0.831777884 秒 |
| 原生调用累计 wall | 0.000835919 秒 |
| 原生调用累计 CPU 采样 | 0.0 秒 |
| 峰值 RSS | 28,532,736 字节 |
| 冻结预算 | 1 CPU、512 MiB、60 CPU 秒、120 wall 秒 |
| 独审新增原生/模型调用 | 0 / 0 |

**原生 CPU 的 0.0 表示该计时方式在短调用上未解析到正 CPU 增量，不是零计算成本。** 完整运行已测得 0.831777884 CPU 秒。本轮没有受控速度对比；为核对正确性，shadow 调用前仍完整重算 Q128。102 个充分条件成立的结果体现可供后续使用的保守判断路径，不是已实现端到端加速的测量。

## 原始证据身份

| 对象 | 字节数 | SHA-256 |
|---|---:|---|
| G 原结果 | 1074787 | `fe9c362d7ce9aac42d822ff25aeaf1be4a2c4de0a11f07a964c87c853e4fd75a` |
| shadow 协议 | 279697 | `9adbf8b3f5b697c4554aac4f09b5a4538f041a788b6031cef62d60513c54d408` |
| `run_v1/RESULT.public.json` | 340031 | `cb47b619730bf053ce8a3375317e4db51e4f8dc91b816809eeb6feffa307fd63` |
| `run_v1/observations.public.ndjson` | 886991 | `d2a1fd71022dabefff1c00551478e55c6de1f1bc13d20eac7109d9042aef1cd2` |
| `RESULT_REVIEW.json` | 36117 | `5fd3ca175aa05117716e6e81dc5ac3b8ebf2b66f1d038e0df14fcbbbca307e48` |
| `audit_shadow_result.py` | 20800 | `cf9efb7291caccf1ccc8aad74cadd815cf44351209c3a3337909cb36b81b4dea` |

执行回执记录主代理提供的原 transport 身份：initial chunk `4cdef8`、session `75442`、final chunk `0b72eb`、exit 0。独审读取保留结果并验证身份，没有冒充自己派发原生运行。

## 闭合范围与公开边界

本次闭合已资格原生算子到实际模型终值记录的只读 shadow 桥接：实际字节来源、固定数学目标、完整矩阵、原生返回、owner 不变和来源不变均有对应证据。

它没有新增模型能力、改变 G 质量结论或提交模型快照，也没有证明全输入 lowering 或完整执行依赖闭包。generation/epoch CAS、当前授权、活动租约、全模型状态兼容和生产回滚仍由正式 owner 执行。文件 SHA、Core 1 和本报告都不是采用权限。

公开名单只包含代码、说明、规则/协议、审查、回执、结果及事件。`LOCATIONS.private.json`、任何 `FAILURE.private.json`、原 ARM/G 及其原始终值向量不包含在本桥公开包中。
