# Q147 两个已冻结存储端点：完整策略恒等筛查准备

## 当前状态

实现、原输入字节冻结和 29 项纯合成资格已完成。**实际 177 世界的 E6 NOOP、端点 head、Actor 和 DP 均未执行。** 唯一实际运行必须等待根代理完整审阅、写入 `ROOT_REVIEW.json` 并预提交本版源码后另行授权。

原输入集有 1,444 件、108,973,471 B，全部从已经保存的原件复制，逐件匹配旧冻结记录；本目录不修改任何原研究输入。`INPUTS_FROZEN.json` SHA256 为 `020a84a7f31645dfad3e1195d0118d99f89740fd4d18f4772de9f2c5af650c23`。准备过程只复制/核验字节，CPU 1.393811895 秒、wall 4.192766841 秒，没有数值 head 或 DP。

上游八个预先规定的首两个存储事件，去重后恰为 `endpoint_01`、`endpoint_02`。本筛查使用全部这两个模型，顺序固定，不按动作变化或收益替换端点。其模型 gzip SHA256 分别为 `89f80fc93e6604b56a2cfa15df4f6dc1ffe678c983dee05ec6804c3d2bbc679a` 与 `c2d1d15a2f375955c654fe6103e5620764d30639d0f49095ccd1b6e716b589b2`。上游原 46,686、外盒和 R4 通过是已存在结果；这里绑定结果原件，不重新计算保护门，也不把通过保护门称作新任务收益。

## 可审阅实现

| 源文件 | 本轮职责 |
|---|---|
| `source/prepare.py` | 只复制并核验源、模型、上游事件与原 177 世界输入；无数值库导入 |
| `source/screen_io.py` | 限定本目录、精确字节 pin、禁止覆盖的输出 |
| `source/screen_adapter.py` | 全部非 Q 工件及 W1/b1/B49 字节绑定；调用保存的原 head |
| `source/screen_cases.py` | 当前 same-call H48、parent forward50、E6 Q3/actions 与保存值动作绑定；无 law 准备 |
| `source/screen_compare.py` | signed-zero 敏感的完整 word 比较、全部动作差分、不可越过的全域 NOOP 门 |
| `source/screen.py` | 唯一实际筛查入口；所有 E6 世界先通过，然后顺序执行两个端点；只对全域相同策略引用旧值 |
| `source/run_once.py` | 单次子进程、CPU/wall 限制，保留 stdout/stderr、退出码、RSS 和部分失败输出 |
| `source/qualify.py` | 只读源/profile 元数据并构造小型合成模型与缓存，不读取实际 H/模型/world/value payload |

九件 `dependencies/` 文件是原始字节副本。其中 `ActorRuntime.head`、`first_legal`、原 AST Actor 构造和 `bind_actor_arrays` 直接复用，没有重写算子。`ActorRuntime.__init__` 会加载原重任务所需组件，因此薄包装使用 `__new__` 只安装 head 所需字段。构造原 NumpyPolicy 只建立完整模型数组，不调用 `predict`、`represent` 或 `actual`。原 `frozen_value_core.py` 仅作为语义身份依赖保存，不导入或调用其 DP。

原 head 仍然逐状态执行完整 `(4,48) @ (48,) + (4,)` F64 操作，保留第四行、原 sigmoid、原 mask 和严格 `>` 的首合法索引 tie。没有改成三行 head、合并 bias 的 49 维点积、批量 GEMM、F32 累加或容差比较。

## 实际运行门与输出

先核验全部源/输入字节和完整原数值 profile，再对模型执行完整非 Q canonical 身份、W1/b1/B49 word 身份与实际落盘 Q147 字检查。每个世界只读原 `CURRENT_H_BINDING.json` 对应的 H48，不能使用历史缓存替代。原 E6 full50 由 parent full50 与保存 E6 Q3 无损组合，并命中旧摘要；保存值文件的 `actions.e6` 必须等于原动作字节。

所有 177 世界、76,984 状态的 E6 full50 与动作必须逐字相同。任何 word、动作、固定 47 列或 profile 不一致，都会停止，不能继续端点阶段。每个端点随后使用同一条 head 路径；保存每世界 Q3、动作字节、full50 摘要与全部变更状态索引。非 root 状态同样参与判断。

若一个端点所有 76,984 动作都等于 E6，才写 `INHERITED_VALUE_BINDING.json`，明确标记 `inherited_from_e6` 并引用两个 law 的原值/路径字段。任一动作变化则只输出 `POLICY_CHANGED_REQUIRES_NEW_PROTOCOL`，不给该端点继承值，不进行 safe-action、优势、teacher 或 DP。部分世界相同不构成全域通过。

失败世界的已获得 full50 和 word 差分会保留。若原 head 内部先失败，保存异常现场中的未验证部分 forward、原行号和最后循环索引；原 head 的成功计数只在整世界结束时增加，因此另记预留行数作为尝试的上界，不把未知尝试误报成成功或 0。控制器记录整次外层时间和退出，不自动重跑。

## 资格结果

`SYNTHETIC_QUALIFICATION.json` 记录 29/29 PASS。覆盖同一原 profile、profile 变化拒绝、低索引 tie、masked tie、非法高分、严格高索引获胜、一个 ULP 打破 tie、原完整 head NOOP、非 root 动作变化、不同 logits 同策略、signed zero、body/B49 修改拒绝、原 fixed-word 拒绝、全域 NOOP 顺序和不完整门、错误数组长度/非有限值、保存 full50 重建、错误 parent/H/状态顺序/Q 轴，以及部分世界或单状态变化不能继承值。

纯合成 head 成功完成 6 行；额外一个故意 fixed-word 失败的两行调用保留为资格反例，合计预留上界 8 行。它们不是实际模型质量结果。外层资格 CPU 4.960530466 秒、wall 6.325217680 秒、peak RSS 224,552 KiB、退出码 0。实际 H、模型、世界和值 payload 读取均为 0，实际 head/Actor/DP/fit/Fresh64 均为 0。

`QUALIFICATION_SOURCE_FROZEN.json` 绑定资格执行时的源码、原依赖、协议和输入 manifest。最终 `SOURCE_FROZEN.json` 再绑定全部执行源、协议与资格结果，供根代理独立核对。

## 严格范围与解释

全部 177 世界均已曝光，145 个 audit 世界中还有 17 个与历史 original49 保护域交叉。这是固定输入上的执行身份筛查，不是新 holdout、泛化试验或端点选择。

在原完整有限 DAG 上，动作逐状态相同，且转移、终止奖励、分支内费用与调用定义保持原身份，逆序归纳给出两 law 的 V、calls、continuations、task_fees 和 root occupancy 相同。本次只绑定原文件并应用该恒等关系，不重新做 Bellman 替换或路径递推。mass/bank 由原缓存复制；本次不能声称重新计算了完整 body。

继承限于原冻结有限图与其缓存输入，不能据此覆盖真实 Owner 所有累计费用路径。当前并未确认这 177 世界有 charges 别名缺陷：已知原 `enumerate_states(full_state=True)` 使用完整状态，原 `evaluate_world` 传入 True；上游三组完整构图链仍由独立审查核对。一般 Oracle.key 的省略反例不能直接当作本批数据的缺陷。

同任务策略只表示原任务 V 与路径调用数 N 没有变化。运行单价、离线成本与摊销仍未绑定，不能升级为 NDU 采用；也没有测量已省下的 DP 秒数。保护门身份、研究筛查身份和实际质量接受保持各自原含义。

## 审阅后唯一执行方法

根代理写入 `ROOT_REVIEW.json`，需 `status=APPROVED_FOR_SINGLE_RUN`，并以 bytes/SHA256 绑定最终 `source_freeze`、`protocol`、`inputs`、`qualification`，预算字段为 CPU 120 秒、wall 180 秒。之后唯一启动方执行：

```bash
/tmp/bbec3217471b-torch-cpu/bin/python source/run_once.py --review ROOT_REVIEW.json
```

实际路径固定为本目录 `run_v1` 和 `run_v1.control`，已经存在则拒绝；最大 head 预留行数为 230,952。控制器给子进程 119 秒 soft/120 秒 hard CPU，报告整次父子 CPU，并以整次 CPU≤120、wall≤180 判断预算。原件、已失败资格和任何未决实际执行均不能被覆盖。
