# WSP27：SciPy 内嵌 HiGHS 的 MIP 初始解接口审阅

## 结论与范围

可以在 SciPy 1.17.0 已有二进制中调用完整 MIP 初始解接口，不需要安装另一份 highspy。实际只读内省得到 HiGHS 1.8.0、githash `222cce7`；SciPy 官方 v1.17.0 的 submodule gitlink 是 `222cce79a2bca866dbfbcd91b55da11336ae88f4`，二者一致。

这使 WSP27 能沿用 WSP25 的数值求解器，并只增加一个事先审计的 incumbent start。需要使用私有接口 `scipy.optimize._highspy._core`，因此必须固定 SciPy 版本、模块字节 SHA、完整原矩阵、选项与接口映射。这里的“同后端”指使用同一个已安装的二进制模块；不能仅凭另一份 highspy 的版本号相同就声称其构建相同。

本审阅进行了官方源码读取、包元数据查询和空 solver 对象的版本、枚举、默认选项内省。**没有执行 LP、MILP、模型 forward、训练或依赖安装。** 代码片段是供实施方使用的接口映射，没有在本审阅中求解任何问题。WSP27 的实际候选、完整矩阵审计与唯一 120 秒搜索由独立运行器负责，本报告不声称其已经完成。

## 来源绑定

1. [SciPy v1.17.0 的 HiGHS gitlink（官方 API）](https://api.github.com/repos/scipy/scipy/contents/subprojects/highs?ref=v1.17.0)
2. [SciPy v1.17.0 的 milp 前端](https://github.com/scipy/scipy/blob/v1.17.0/scipy/optimize/_milp.py)
3. [SciPy v1.17.0 的 HighsLp 映射与调用顺序](https://github.com/scipy/scipy/blob/v1.17.0/scipy/optimize/_highspy/_highs_wrapper.py)
4. [固定 HiGHS 绑定源码](https://github.com/scipy/HiGHs/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/highs_bindings.cpp)
5. [固定 setSolution 实现](https://github.com/scipy/HiGHs/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/lp_data/Highs.cpp)
6. [固定 MIP 初始解可行性与 gap 实现](https://github.com/scipy/HiGHs/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/mip/HighsMipSolver.cpp)
7. [固定 MIP start 使用条件](https://github.com/scipy/HiGHs/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/mip/HighsMipSolverData.cpp)
8. [官方 MIP hot-start 文档](https://ergo-code.github.io/HiGHS/stable/guide/further/#MIP)

完整 16 项源码 URL 与 Git blob 身份在 `SOURCE_IDENTITIES.json`。该表的 `utf8_char_count` 是字符数，不冒充 UTF-8 字节数；Git blob 身份来自官方 API。原始只读内省输出另存文本。

### 版本与包可用性

查询时 PyPI 当前版本为 **highspy 1.16.1，2026-12-02 发布**；官方 tag 指向 `ae2dc9ee986af5687dc9c0bf2759f3d5e8b558da`。该版源码也暴露 full 与 sparse `setSolution`，Python 要求 >=3.9。采用这一新版会改变原 SciPy 1.17.0 / HiGHS 1.8.0 后端，不纳入此次“同后端”方案。

[highspy 1.8.0 的 PyPI 页](https://pypi.org/project/highspy/1.8.0/)仍列出 CPython 3.12、Linux x86-64 manylinux2014/glibc 2.17 wheel，文件
`highspy-1.8.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl`，PyPI 标示约 2.2 MB、SHA-256
`68b3916f12e8afd17feb5cf2a1ad7ad84c36ac347d9d6b2c5854f2c2444ec351`。
这只证明发布了匹配平台的包，不代表已在 Kaggle 安装验证，也不证明其二进制等于 SciPy fork。

本地已安装内嵌模块的实际字节数是 6,344,272，SHA-256 为
`7661f5a0433c6ab11b6612393f2e8100c7e9e4a05baf724aa861ff051343eb5e`。
云端必须自行记录实际模块 SHA；不得从本地记录推断云端 wheel 相同。

## 原模型映射与初始解

公共 `scipy.optimize.milp` 没有 x0 参数。其私有包装器本身创建 `_core._Highs()`、填充 `HighsLp`，随后 `passModel`、`run`。以下把中间增加的初始解调用显式写出；cost、CSC 数据、bounds、integrality 必须取自同一冻结原问题。

```python
from scipy.optimize._highspy import _core as core

h = core._Highs()
lp = core.HighsLp()
lp.num_col_ = n
lp.num_row_ = m
lp.a_matrix_.num_col_ = n
lp.a_matrix_.num_row_ = m
lp.a_matrix_.format_ = core.MatrixFormat.kColwise
lp.col_cost_ = c_float64
lp.col_lower_ = lower_float64
lp.col_upper_ = upper_float64
lp.row_lower_ = row_lower_float64
lp.row_upper_ = row_upper_float64
lp.a_matrix_.start_ = csc_indptr_int32  # n + 1 entries
lp.a_matrix_.index_ = csc_indices_int32
lp.a_matrix_.value_ = csc_values_float64
lp.integrality_ = [core.HighsVarType(int(v)) for v in integrality]
lp.sense_ = core.ObjSense.kMinimize
lp.offset_ = 0.0

# Set the frozen original options; record every returned status.
# Then load the unchanged original model.
load_status = h.passModel(lp)

start = core.HighsSolution()
start.col_value = x0_float64.tolist()  # all 5943 variables
start_status = h.setSolution(start)

# Actual run belongs to the separately frozen WSP27 runner.
run_status = h.run()
model_status = h.getModelStatus()
info = h.getInfo()
solution = h.getSolution()
runtime_seconds = h.getRunTime()
```

固定源码的 full setter 根据列向量长度识别 primal 值，并计算行值；不需要调用者填充 row_value、dual 或 value_valid。为减少歧义，传入恰好 n 个有限列值。调用前已经完成完整模型审计，不能把 setter 作为可行性门。

另一重载是 `h.setSolution(k, indices_int32, values_float64)`。未指定变量保持 undefined，不会自动设为零；此接口适合 partial starts，但可能触发求解器完成/修复过程。此次已知完整 seed，应使用 full overload，避免把另外的补全优化混入“直接传入已知可行解”的解释。

### 枚举与状态

本地实际绑定：

| 类型 | 关键枚举 |
|---|---|
| HighsStatus | kError=-1；kOk=0；kWarning=1 |
| HighsVarType | kContinuous=0；kInteger=1；kSemiContinuous=2；kSemiInteger=3 |
| primal solution status | none=0；infeasible=1；feasible=2 |
| HighsModelStatus | kOptimal=7；kInfeasible=8；kTimeLimit=13；kIterationLimit=14；kSolutionLimit=16 |

完整 model status 枚举见内省文本。不要将 HiGHS 原枚举直接当成 SciPy 对外的 0–4 status；SciPy 前端另外做了映射。

`setSolution == kOk` 仅表示 API 收到了可接受结构的数据。MIP 构造/运行阶段还要检查列边界、行边界、整数性，并且只把可行初始解用于 incumbent/primal bound。该区别由固定源码直接支持。不能只看 setter 返回值，也不能只看求解前的 `solution.value_valid`。

运行后的可用结果至少同时要求：没有调用错误、`info.valid`、`info.primal_solution_status == core.kSolutionStatusFeasible`、`solution.value_valid`、完整有限列向量；再经过独立原矩阵、实际序列化模型 forward 和 Fraction 价值验收。时间上限状态可以含有有效 incumbent；并非必须返回 kOptimal 才能进行后续验收。

## 与 WSP25 对齐的选项

已只读核对原 `planner.solve`：time_limit=120、mip_rel_gap=0、node_limit=100000、presolve=True、disp=False。SciPy 前端映射如下：

| SciPy 输入 | 内嵌 HiGHS 选项 |
|---|---|
| time_limit=120.0 | time_limit=120.0 |
| mip_rel_gap=0.0 | mip_rel_gap=0.0 |
| node_limit=100000 | mip_max_nodes=100000 |
| presolve=True | presolve="on" |
| disp=False | log_to_console=False |

原来未显式设置的数值选项应保留默认：mip_abs_gap=1e-6、mip_feasibility_tolerance=1e-6、primal_feasibility_tolerance=1e-7、threads=0、parallel="choose"、random_seed=0。不要顺手把 threads 改为 1、把绝对 gap 改为 0、或者将 solver 可行性容差改为 1e-8，除非另行声明改变实验条件。原矩阵 seed 预审的 1e-8 门与求解器的 1e-6 MIP 容差承担不同职责。

求解器日志开关可以单独记录，但不要将日志修改混入数值选项。若保留 disp=False，可通过独立日志文件记录 MIP start 的可行性消息。

## 结果字段与解释

固定绑定提供 `objective_function_value`、`mip_dual_bound`、`mip_gap`、`mip_node_count`、`primal_solution_status`、`max_primal_infeasibility`、`max_integrality_violation`、`num_primal_infeasibilities` 与 `valid`。

`mip_gap` 是比例：非零有限 primal bound 下为绝对 primal/dual 差除以 primal bound 绝对值。日志才乘以 100 显示百分比；primal 为 0 时另按边界是否也为 0 返回 0 或 infinity。不要因旧版字段说明中有 "(%)" 就再误解该值。

若原问题以最小化负效用编码，且 offset=0：

- 原始 minimization incumbent = `info.objective_function_value`；
- 原始 minimization lower bound = `info.mip_dual_bound`；
- 效用 incumbent = 前者取负；
- 效用 upper bound = 后者取负。

保留原始值、转换后的值、模型状态和调用状态。没有可行解时不把默认 objective 数值当成 incumbent。浮点 MIP bound/gap 是求解器数值报告，不是 Fraction 形式最优性证书；mip_rel_gap=0 仍保留原 mip_abs_gap=1e-6。

## 对 WSP27 的实施建议

1. 从 WSP26 已序列化候选计算 actual delta，按 WSP25 原列布局填入 old-guard onehot 以及两 law 的精确策略价值转 float64，形成全部 5943 维 x。
2. 在未经简化、加约束或更换变量域的原问题上，审计所有 21368 行、列边界、整数性、有限性和 shape；同时保存原矩阵及 seed 身份。
3. 只有预审门通过，才调用一次 full setSolution 和一次 120 秒 run；以完整原问题继续优化，不固定整数策略，不增加目标切平面。
4. 返回候选仍须原序列化、完整 forward、全部状态两 law 的 Fraction retention 门；不因 numerical incumbent 或 gap 好看而省略。
5. 若固定版本私有接口在实际云环境缺失或二进制身份不合预期，明确停在接口阻塞，不静默安装最新 highspy 或换数值后端。

这是接口和来源审阅结论，并不预判 WSP27 是否会找到更高价值策略。已知可行 seed 可以闭合“没有可行 incumbent 输入”这一具体缺口，但不会自动闭合搜索最优性或真实未见数据泛化。
