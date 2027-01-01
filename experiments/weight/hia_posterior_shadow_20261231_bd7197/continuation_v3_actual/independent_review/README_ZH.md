# 原生 fixed-field shadow v3r2：实际终态独立复核

## 结论

真实原生事务完成并恢复了两个父字段；候选整体仍被质量门拒绝。独立复核通过不代表模型质量通过，也不构成生产采用。

本次只读取既有实际证据：未重新运行模型、head、精确权重读出函数、Q16 oracle、bootstrap 或原生内核。主审查文件为 ACTUAL_NATIVE_INDEPENDENT_REVIEW.v1.json；完整来源与封包逐字清单为 BINDING_INVENTORY.json；verify_saved_native.py 是独立的标准库证书检查器。

## 实际执行及复核覆盖

唯一实际运行 ID：bd719729-native-joint-positive-shadow-v3r2-LOCAL-once。外部退出码 0，进程已回收；外层观测 11.0496968009993 秒，科学区间 10.767276145999858 秒，最大 RSS 82,563,072 B。实际地址空间限制 512 MiB，单核 affinity；原外层上限 180 秒、科学上限 120 秒保持。

- 87 个输出 ZIP 成员逐字匹配完整实际输出目录。
- 19 份冻结源码、18 项输入及 root dispatch、最终绑定审查、外部日志与真实退出身份一致。
- 1,536 条已保存样本，HCSN/EWMA 各经过 parent、staged、restored 三阶段；共 9,216 条 qualified head 记录，实际原运行计 18,432 次双行 dot。
- 逐条核对保存特征与 score 字节身份、误差证书算术及区间包含、符号判定；全部 3,072 条恢复输出与对应 parent 输出逐字一致。未重新计算任何权重向量乘积。
- 四次 field96 原生调用覆盖两个隔离的 384 B F32 目标：同一地址上的 parent → candidate → parent，generation 0 → 1 → 2，完整字节快照和 canary 均一致。
- 14 次 NDU 原生调用，18 对 attempt/return 事件闭合；28 份保存的整数平方根见证满足 k² ≤ A < (k+1)²，量化、C、打包输出及严格误差区间一致。
- 生产采用、训练、新候选、Core 状态前向、样本生成、native 重编译与本次复核新增 head/native 调用均为 0。

最大已保存读出误差为 3380155418757627 / 40564819207303340847894502572032。这个数属于实际运行的保存证书；复核没有重算其 exact dot 中心或全状态误差界。

## 所有质量门保留

下表是各族 256 条已暴露样本中，候选相对 parent 的正确数量变化。static_iid 与 static_long_shift 的门为至少 +13，其余族为至少 −5。

| 族 | HCSN 正确数变化 | HCSN 门 | EWMA 正确数变化 | EWMA 门 |
|---|---:|---|---:|---|
| static_iid | +36 | 通过 | +36 | 通过 |
| markov_iid | +4 | 通过 | +4 | 通过 |
| forced_iid | −2 | 通过 | 0 | 通过 |
| static_long_shift | +46 | 通过 | +48 | 通过 |
| markov_high_hazard | −6 | **失败** | −8 | **失败** |
| double_switch | +4 | 通过 | +6 | 通过 |

原来的 12 门仅通过 10 门。两个同 pair 索引的六族组合人工 law 都得到 Q16 明确改善，但这不覆盖原来的质量拒绝。

14 份 NDU 比较中，10 个明确改善，3 个明确下降，1 个 status 0。下降分别是 HCSN forced_iid、HCSN markov_high_hazard、EWMA markov_high_hazard；EWMA forced_iid 返回 status 0。HCSN forced_iid 的负比较与其有限面板门通过并不矛盾：该门允许最多退步 5 条，而实际退步 2 条。

## 工程和科学边界

这些 law 由 128 个已保存镜像对的正确率构造，六族组合也采用人为固定的同索引配对。它们不是交易回报分布、真实场景混合分布或已建立金融语义的 Call/Put / Continuation Q。原生 gate 认证的是存储 binary64 atoms 上的 F；本轮没有把结果提升为理想有理数 law 或真实交易全局 NDU 的改善。

这是隔离、串行所有权下的 stage/read/compare/restore 验证。原报告明确保留 full_core_state_error_enclosure=false、crash_safe=false、atomic=false。成功恢复不证明并发生产发布、崩溃恢复或完整状态动力学正确。

原 360 秒方案、v2 和 v5 的失败记录保持原状；v5 的四次拒绝读取路径仍为 UNKNOWN_NOT_RECORDED。历史唯一逻辑 Core 数 252,034 与实际累计区间 [252,230, 252,426] 分开；此次新增 Core 为 0。新来源独立准入从未把旧物理失败改写成成功。

## 精确主件身份

- 原 RESULT.json：65,460 B，SHA256 918f96078b0a9a3dbfe059b471235bf4d044390fa8066d6cf9d361e4c0b44c87。
- 原 actual_once.zip：4,942,654 B，SHA256 c6e31390560fefc767e9ecac445a27e98b6a01615d3363dc736f08558de5869e。
- 原外部终态：1,514 B，SHA256 bfefc13c15ab550ce2cb7ef4df803d5d5f35b01afa5e03b3b48e1198363546a7。
- 本独审：13,316 B，SHA256 74ac0b400152033298163333ecbe1e270f4fa727a63dfbd09b4b536977e4cb56。

本目录是实际运行后的新增只读复核产物；原 actual_once 目录及原 ZIP 均未改动。
