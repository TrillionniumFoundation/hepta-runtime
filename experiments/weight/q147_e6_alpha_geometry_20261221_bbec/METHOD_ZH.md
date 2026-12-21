# 四方向 α 几何诊断：冻结执行方法

此目录只准备一个有界、只读几何诊断。实际运行须由 root 审阅完整源、输入与合成资格，并先发布冻结版本；当前没有 `run_v1`，没有计算实际四方向斜率、α上限或首换值阈值。

## 固定问题

起点为既有 E6；终点按 raw ridge、raw Adam、aligned ridge、aligned Adam 的原冻结顺序。仅分析 α∈[0,1]。Q147 按每动作48个hidden权重加bias排列。模型完整字节、原候选manifest、原guard输出、八个shared合同输入、上游common协议/结果、四份原codec/checker均冻结。

每个方向先在有理数域定义 d=c−E6。实际路径固定为 CPython 分立 F64 减法、乘法、加法，最后以 `struct` 存为F32；不使用FMA。α=0直接复用E6原字节，正α的全部坐标照算，包括d=0，不加复制分支。几何诊断只计算此路径的误差界，不实际生成某个α的参数。

实际Q原件必须逐字F32可表示；B49及全部非Q字段须与原共同R3模型相同。E6、ridge-parent、legacy196中心分别绑定。所有原输入、来源代码与资格在开始和结束时再次按SHA核对。

## 原门与四方向运算

未修改的 `load_shared_problem.py`/codec负责解码原合同，确认11,094个old常量、6,022个new常量和16,404个B trust谓词；这些常量的旧严格tie与非严格tie规则保持不变。active行使用 `original_active_rhs` 的精确有理数，不使用历史directed/tightened RHS。

针对13,165个active行，缓存原H49与E6、四方向、四组误差向量的精确表单。记录原identity、E6 slack、每方向slope及完整舍入误差行界。Fraction外盒使用legacy中心±原halfside，另外检查294条标量条件，不用历史inner box。

E6原门最小slack与既有checker结果逐字有理数一致；α=1代入所得四端点的失败行索引与原结果一致。五个既有完整196维端点R4范数重新按原legacy中心精确代入，并与保存值相等。端点同在R4球内，故理想线段全部在球内。

实际舍入R4另给充分界：若A为两端点范数平方的最大值、E2为全坐标舍入误差上界平方和，则检查 `r=16−A−E2≥0` 且 `r²≥4*A*E2`。它与 `sqrt(A)+sqrt(E2)≤4` 等价，避免浮点sqrt。该界失败仅表示未证明，不表示实际R4失败。

## 三类结果，禁止混用

1. **整条声明路径排除。** 必要外包U_outer包含所有可能通过实际线性门/外盒的α；若[0,U_outer]的实际pre-F32值全部位于E6原舍入单元，则整条[0,1]没有不同的可行落盘端点。
2. **仅连续可行子区间无变化。** [0,U_linear]有上述无变化证明，但U_outer范围未证明；连续区间外的舍入再进入仍未排除。
3. **未排除，不宣称可行。** 任一所需包含证明未成立，可能是误差界保守、signed-zero特殊情况或真的存在变化；本次不搜索来区分。

有符号零单列：正α、零数值方向时，实际F64加法得到+0；起点为−0就不能给逐字不变证明。起点为零且方向非零的情况保守报告未证明。若上界小于最小正F64字，则范围内仅有α=0控制。普通坐标的舍入单元使用精确相邻F32中点，偶数tie取闭边，奇数tie取开边。理想单次RN32阈值仅作单独参考，不能冒充实际双舍入阈值。

## 范围与费用

不读取177世界价值、动作或forward，不读取Fresh64，不调用Actor/head/fit/DP，不生成新的完整Q147端点或checkpoint，不选择政策，不核验风险/R3地板/NDU，不写owner。输出方向、门限、误差与证明记录；它们不是模型发布。

预算为完整进程CPU硬120秒，软信号118秒；墙钟信号178秒、外层上限180秒，协作检查CPU116秒/墙钟176秒。最多9×2×13,165×49=11,611,530个缓存点积项，实际缓存命中和全部常量、盒、序列化、输入SHA及IO费用均记录。dot/term是逻辑计数，不是总机器指令数；最终过程CPU和外层同步墙钟均须保存，不能只用局部点积耗时声称加速。

任何异常/预算失败保留 `FAILED.json`、部分已完成文件、stdout/stderr和return code；不自动修改源、放宽预算或重跑。准入前异常也由外层runner保存。原历史源中的 `no_further_candidate_or_search_authorized` 是其历史输出字段；本诊断的授权仅来自另外的root review，且仍不创建候选。

## 执行接口

资格仅处理固定toy，13组覆盖斜率/tie、exact与tightened门、outer与inner box、完整B半径、F32邻字/次正规数、双舍入、signed zero、区间误差、舍入再进入、必要外包、无变化包含、稀疏点积缓存及参数布局。

实际命令待root明确执行，环境与资格相同：

```sh
env PYTHONNOUSERSITE=1 OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 /tmp/bbec3217471b-torch-cpu/bin/python -B source/study.py --review ROOT_REVIEW_APPROVAL.json
```

Review JSON须含schema=`hepta.alpha-geometry.review.v1`、actual_geometry_authorized=true、single_actual_run_only=true、最终SOURCE_FROZEN的SHA，以及prefrozen_publication_commit的40位不可变提交。`run_v1`只允许创建一次。

无论几何结果如何，后续α候选集合、safe动作排序、R3/风险/价格验收均须另行冻结。此运行不会自动进入拟合或新的候选评价。
