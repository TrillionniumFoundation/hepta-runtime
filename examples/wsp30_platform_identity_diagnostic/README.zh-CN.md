# WSP30：平台身份差异诊断

这是与 WSP28/WSP29 分开的观察协议。触发条件是主代理报告：WSP28 在 ROG 的首次实际集成停于 prepare_only_frozen_old1004，错误为 “fixed action/feature identity differs”，尚未发生 native 调用或 LP。本包没有重新执行该失败实验，也不修改其证据。

**当前交付只完成源码、语法检查和协议封存。实际模型重构调用为 0。** 是否在 ROG、Kaggle 或其它获准环境运行，由主代理在审阅后决定；每个执行目录只允许一次完整诊断。

## 能从源码确定什么

[原 WSP28 prepare](../wsp28_native_affine_margin/run_checkpoint.py) 把两个判定放在同一个条件中：

- 固定 target action 的字节 SHA 是否一致；
- H 的字节 SHA 是否一致。

因此原错误不能单独告诉我们哪个值不同，不能从报错文本直接推断 glibc、BLAS 或 tanh 是根因。版本号与源文件 SHA 相同，也只绑定了部分执行身份。

[原 prepare_world](../wsp19_checkpoint_research/neuron/guard_weight_compile/run_compile.py) 在该门之前已验证原 state order、action map 与固定 certificate 的变化标记，并计算普通路径和 checked 路径的动作差。这些检查支持状态与行为的部分一致性，**不证明 H 在两个平台逐位相同**。

目标动作来自已冻结 certificate 的局部动作编号，经已绑定 action map 转成固定 np.int64 数组。这条路径的主要依赖是固定输入、顺序、映射和存储字节序。H 则包含真正的浮点数值计算。本诊断分别报告二者，不预判谁会失败。

## H 的实际依赖路径

固定历史源码为 private-ci commit
5669aa349fde9eb0b6692dbfaa55a1b9897f6e69。涉及：

- [joint_deploy.py](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_deploy.py)
- [planning.py](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/planning.py)
- [checked_replay.py](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/checked_replay.py)
- [joint_law.py](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_law.py)

实际 renewal 母本的 represent 从 prior mass 出发，用**已存储 transition tables**逐步做 matrix product；有观测时，计算 emission、逐项相乘、求和和归一化。forecast bank 用相同表向未来传播，再对坐标阈值 mask 求质量。public features、当前 mass 和 bank 拼成 85 维输入，经过

\[
h=\tanh(W_1[{\rm public,mass,bank}]+b_1),
\qquad H=[h,1].
\]

原完整 forward 的 head 再做 matrix product、bias、clip、exp/sigmoid 和 terminal 分数映射。

这里可能受不同数值实现影响的环节包括矩阵乘加的归约顺序、可能的融合乘加、求和归约和向量化超越函数。但仅凭源码不能判断实际平台选择了哪一个 kernel，也不能用一项库版本差异证明因果关系。CPU SIMD dispatch、运行中的 BLAS 架构/线程配置、实际本机库字节身份需要独立记录。

特别地，**renewal 部署 H 直接使用已存储的 transition tables，不在该 represent 路径中重新用 SciPy expm 生成表**。因此不能把 independent law 的 expm 当成 H 变化的直接来源。

两个 graph 的依赖又不同。learned graph 从模型的 stored tables 构造；independent graph 的物理映射使用 expit/tanh，reset 分布使用 ndtr，transition 使用 SciPy expm。graph 概率最终按原规范化程序转成 Fraction。输入到 Fraction 的浮点字若改变，后续“精确”有理数与 graph hash 仍可能不同；Fraction 不会消除其输入的舍入差异。

## checked 路径的含义

原 planning.load_context 保留既有 AST MatMult→checked_mm 重写；WSP28 的 ActualPolicy 则来自原始 joint_deploy，没有这个算术重写。checked_mm 对向量乘法使用显式 multiply+sum，对矩阵乘法使用固定声明的 einsum 路径，同时与普通 np.matmul 比较，超过其原容差时拒绝。

本诊断不增加新的 AST 变换、hook 或 NumPy monkeypatch。它仅调用原 prepare_world，并记录原返回值中的 baseline_arithmetic_action_mismatches、original_forward_vs_checked_score_max 和原 raw graph 的 probability sum error。

这些是**当前平台两条已有路径之间的差**，不是 ROG 对原 Kaggle 的差。checked_mm 自身仍调用 NumPy 数值实现，也不能被误称为脱离 CPU/库的形式实数执行。

## 最小冻结执行

[PROTOCOL_FROZEN.json](PROTOCOL_FROZEN.json) 绑定原 WSP28 integration 协议、WSP29 协议、mother A、两个旧 world、全部来源文件与本包四个源。

[run_diagnostic.py](run_diagnostic.py) 对每个 world 恰好调用一次原 prepare_world，总预算两次。原函数内部的断言、重构算术、原 forward 和 graph 生成均保持原样。诊断外不再执行额外 forward，不求 LP，不加载原生 kernel，不检查候选或改变任何权重，不修改线程/SIMD/BLAS 设置。

观测阶段将以下项逐项分开：

| 项 | 比较基准 |
|---|---|
| world 与 state count | 原 WSP28 world identity |
| root state | 原冻结 ctx.initial(public) 的纯状态构造 |
| state order | 原 old_results 的 topological state SHA |
| action map | 原 old_results 的 action map SHA |
| masks | 从返回 mask 解出的动作编号 SHA；不杜撰旧 mask 字节参考 |
| target | 原 WSP28 fixed target SHA |
| H | 原 WSP28 features SHA |
| learned / independent graph | 原 WSP28 各 graph SHA |

原返回值的 native dtype、shape、strides、字节 SHA 与有限性也记录。它们是观察结果，不会被填回旧 expected SHA。

没有传入任何旧 H/scores 数组，因此**跨平台 absolute error、relative error、ULP distance 均记录为 unavailable**。不同 SHA 只说明身份不同，不能据此估计误差大小、判断“只有一 ULP”或断言可忽略。

## 数值运行时证据

[profile_runtime.py](profile_runtime.py) 只读采集 NumPy/SciPy 的公开 config/runtime API、已存在的 threadpoolctl 信息、CPU vendor/model/flags、libc 信息和已加载数值库文件的字节 SHA。缺少 API 或可选包则记录 unavailable，不安装替代包，不更改运行参数。

NumPy 的 opt_func_info 说明已注册函数的 dispatch 信息，并不追踪每一次 BLAS 调用；threadpool_info 给运行中的库配置，实际库 hash 使用文件内容，不把 soname 当成字节身份。libc 版本与 libm 字节身份分别保存，不能从一个 glibc 字符串反推出 tanh 必然调用哪个实现。

没有环境变量清单或凭据读取。原 config/runtime 输出可能含安装路径，完整文本只进入私有快照；机器 node 字段额外去标识。公共 profile 只保留限定的数值身份字段和哈希。

## 输出与复用边界

执行：

~~~bash
python run_diagnostic.py \
  --research-root <原 WSP26 同源目录> \
  --output <全新公开目录> \
  --private-output <外部全新私有目录>
~~~

公共输出包含运行开始、两份 BEFORE_PREPARE、成功重构 world 的独立观察报告、NUMERIC_PROFILE、RESULTS、MANIFEST、COMPLETE；遇原断言或其它错误时保存 FAILURE，不重试原 world。

私有 allowlist 是：

- WORLD_0.npz、WORLD_1.npz：原返回 H、scores、target、两路径 action、masks、两 law posterior/terminal rewards；
- GRAPH_0.json.gz、GRAPH_1.json.gz：完整状态/任务元数据、规范化 Fraction graphs 与原 raw edges；
- RUNTIME_PROFILE.json；
- SNAPSHOT_MANIFEST.json。

NPZ 只写数值数组，不含 object array；将来读取必须使用 allow_pickle=False。原模型参数不另行导出。成功观察返回 observations_complete，即使某些 expected hash 不匹配；这不是 WSP28 native gate 通过。all_frozen_identities_match 必须单独读取。

后续如果取得来源绑定的参考数组，可在不重算 forward 的条件下比较快照；如果希望改用某个平台的新 H/graph，则必须另立协议、重建相应数学与执行证据。原 WSP28 的失败、原 expected SHA 和原 WSP29 的输入门继续保留。本诊断没有授权放宽这些门，也不把新的观测改写成旧实验成功。

