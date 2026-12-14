# WSP27：已有权重候选的完整可行性审计与一次热启动价值规划

WSP27 将 WSP26 已验证的 147 词 Q-head 候选，转换为 WSP25 原问题的完整 5,943 维初始解。它首先审计全部变量域、整数域及 21,368 条约束，只有通过冻结的门才向同一个 HiGHS 后端提交一次 120 秒热启动搜索。目标函数、矩阵、变量和约束都沿用 WSP25；本实验回答的是“提供一个已知策略候选是否能帮助原问题取得可验证的结果”。

本目录的冻结源码和合成资格已经完成。本文记录冻结时的设计及验收边界；实际云端运行、成功或拒绝结果应以独立执行回执为准，不把合成资格计入真实模型结果。本研究仍使用已暴露的 old1004 开发数据和两种已知点转移律，没有新的保留集、市场观测或生产部署。

## 1. 为什么需要完整初始解

[WSP25](../wsp25_known_law_weight_planner/README.zh-CN.md) 在预算内没有返回可用 incumbent，不能据此断言指定权重盒内没有可行策略。[WSP26](../wsp26_fixed_policy_margin/README.zh-CN.md) 固定旧 guard 的动作表，求得实际可序列化的 Q147 候选，经过完整 NumpyPolicy 和两种已知 law 的全状态校验。其公开结果在 [WSP26 RESULTS.json](../wsp26_fixed_policy_margin/evidence/cloud/run/RESULTS.json)。

WSP26 只需求固定策略的间隔；WSP25 同时含动作选择和 Bellman 价值变量。因此不能只把 147 个参数增量交给求解器，或者把求解器接受输入的返回码当成“完整初始解可行”。WSP27 显式填充并审计下面三部分。

| 变量 | 数量 | 来源 |
| --- | ---: | --- |
| Q-head 参数增量 | 147 | 候选与母本实际存储词的精确 Fraction 差 |
| 每个状态的合法动作 one-hot | 3,788 | 旧 guard 在 1,004 个状态上的固定动作 |
| 两种已知 law 的策略价值 | 2,008 | 原状态图上该固定策略的精确 Bellman 递推 |
| 合计 | 5,943 | 每个原变量恰好赋值一次 |

旧问题保留 1,004 条 one-hot、5,212 条可编辑分数比较、各 7,576 条 Bellman 上界和下界约束；另外保留原变量界内的固定终止动作排除和解析动作剪枝。冻结矩阵、目标、上下界与整数类型的联合 SHA256 为：

`4918ad7fec0dc0a3188e648c5d830c0cbad1eae42780f36eec88898fb3dea7da`

模型规模及源身份来自 [冻结协议](PROTOCOL_FROZEN.json)。详细数学对象和精度区分见 [MATH_NOTES.zh-CN.md](MATH_NOTES.zh-CN.md)。

## 2. 三道不同的验证

### 输入候选的语义验证

输入必须是冻结 WSP26 候选的完整 gzip JSON checkpoint，先核对压缩文件及 canonical JSON SHA。继续检查原母本身份、非 Q 支持不变、Belief 行逐位不变、实际参数盒和 Frobenius 限制。

旧 guard 的完整动作表和两种 law 的价值哈希必须与已封存 WSP26 结果一致。理想 affine 间隔重新用 Fraction 计算，且必须等于原证书中的值并达到 `2^-16`；原完整 NumpyPolicy 的机器前向动作、固定终止规则和实际可编辑比较 `2^-17` 门另行验证。这两个间隔对象不能互相替代。

### 完整数值编码验证

语义向量由精确参数差、one-hot 和 Fraction 策略价值组成，每个坐标只转换一次为 float64。随后：

1. 检查全部变量上下界和整数域；
2. 使用原 CSC 数值矩阵计算所有行；
3. 另以 CSR 的存储值为 Fraction，逐项独立累加所有行；
4. 两种残差检查均必须处于预先冻结的绝对 `1e-8` 门内；
5. 使用转成 float64 的参数增量重新执行原序列化流程，重构的完整 checkpoint canonical SHA 必须与输入一致。

结果同时记录 `within_declared_warmstart_tolerance` 与 `strict_exact_encoded_primal_feasible`。前者通过不表示后者通过：一个小于 `1e-8` 的正残差仍然是严格实数不等式的违约。完整向量和逐行细节留在私有输出，公开报告只含计数、最大残差、标量摘要与哈希。

### 搜索之后的实际模型验证

若后端返回可检查的候选，先重复编码审计，再序列化并调用原 WSP25 完整验证器。接受仍要求 Q 支持和实际参数界正确、机器前向动作与所选动作一致、实际间隔通过、两个已知 law 下的全部 1,004 个状态均不低于母本 A。

另加的接受条件是四个“world × law”根价值的等权平均不低于输入 oldguard。**全状态保留的基准是母本 A；相对 oldguard 的接受门只约束根价值平均。** 因此另行报告每个 world/law 根的变化，并在所选动作与完整前向相同时报告相对 oldguard 的全状态正、零、负计数。这些细分报告不会改变搜索矩阵，也不构成额外接受条件。

## 3. 同一个后端，明确的执行边界

SciPy 公共 `milp` 接口没有本实验需要的初始解入口，因此本目录直接使用 SciPy 1.17.0 自带的 `scipy.optimize._highspy._core`，没有另装不同版本的 highspy。独立接口审计见 [INTERFACE_AUDIT.zh-CN.md](evidence/interface/INTERFACE_AUDIT.zh-CN.md)。

冻结版本为 HiGHS 1.8.0、githash `222cce7`；扩展模块 SHA256 为：

`7661f5a0433c6ab11b6612393f2e8100c7e9e4a05baf724aa861ff051343eb5e`

执行前严格核对 Python、NumPy、SciPy、扩展模块字节身份和保留的默认选项；不匹配即拒绝。通过 `HighsLp` 传入原 CSC 模型后，再读回模型核对目标、界、矩阵和整数类型。提交完整 `HighsSolution.col_value` 后再次读回，要求初始向量字节相同。`setSolution` 返回 kOk 仅说明接口接收了数据，不能代替独立可行性审计。

| 选项 | 本轮值 |
| --- | --- |
| time_limit | 120 秒 |
| mip_max_nodes | 100,000 |
| mip_rel_gap | 0 |
| presolve | on |
| log_to_console | false |
| 科学子进程 CPU affinity | 1 个 CPU |

其余默认值保持原样，包括 `mip_abs_gap=1e-6`、`mip_feasibility_tolerance=1e-6`、`primal_feasibility_tolerance=1e-7`、`random_seed=0`。所以数值状态 optimal 或报告 gap=0 不能升级为有理数意义的全局最优证书。

预检成功之后最多调用一次真实问题的 `run()`，不添加目标下界约束，不修复失败候选，不自动重试，不另跑冷启动。求解状态、解有效性、可行解状态和有限数值范围分别记录。准备和后验验证耗时单列，120 秒是搜索预算。历史 WSP25 与本轮不能当作同一时刻、重复测量的硬件性能基准。

## 4. 合成资格与代码审查

[QUALIFICATION.json](QUALIFICATION.json) 记录首次合成资格：7 项检查、3 项独立异常拒绝、1 次小型合成 MIP 调用；真实问题求解调用和实际模型前向均为 0。

手算对象保留 147 个参数坐标，但只有 2 个状态、2 种 law、155 个变量和 22 行约束。已知 seed 的两个根价值为 `7/8` 与 `5/8`，等权目标为 `3/4`。资格验证了完整变量构造、矩阵身份、模型/选项/初始向量回读、求解输出及手算目标，还验证了分数型 one-hot、参数越界和 Bellman 行违约会被发现。专门的微小正残差案例证明“容差通过”与“严格精确可行”确实分开报告。

独立审阅为只读，没有重复资格或模型实验：

- [CODE_REVIEW.md](evidence/CODE_REVIEW.md) 与 [审阅身份回执](evidence/CODE_REVIEW_RECEIPT.json)；
- [根审阅](evidence/ROOT_REVIEW.json)；
- [官方接口和本地只读内省清单](evidence/interface/MANIFEST.json)。

冻结协议 SHA256：`98b161072641fb0d6fd6a245a57f2f9ca971862a0a01fb67907ab5c89b1ef375`。资格 SHA256：`87e4b903e51db421f9f7e7a78969722afea68eaa69a01d8437554a009799cc1c`。科学代码和文档的可发布范围由 [SCIENCE_MANIFEST.json](SCIENCE_MANIFEST.json) 单独列出；云传输及后续运行回执有自己的清单。

## 5. 文件与重放接口

| 文件 | 职责 |
| --- | --- |
| [bridge.py](bridge.py) | 完整向量构造、浮点/Fraction 双审计、原模型回读和私有 HiGHS 接口 |
| [run_incumbent.py](run_incumbent.py) | 固定源与候选身份、预检、唯一搜索、原完整验证器和结果封存 |
| [freeze_protocol.py](freeze_protocol.py) | 将源、后端、资格和原问题身份写入 create-only 协议 |
| [test_qualification.py](test_qualification.py) | 小型手算对象和明确拒绝案例 |
| [fetch_source_bundle.py](fetch_source_bundle.py) | 复用 WSP25 固定 commit、逐文件 SHA 的源获取器 |
| [vendor/wsp25](vendor/wsp25) / [vendor/wsp26](vendor/wsp26) | 字节不改的原 prepare、验证和证书实现 |

真实执行接口如下；运行目录须全新，私有输出须在源码仓库之外。科学子进程必须预先绑定到一个允许使用的 CPU，并安装协议指定的解释器及数值库。缺少原始源、私有候选或精确版本时停止，不生成替代输入。

```bash
python -B run_incumbent.py \
  --research-root /path/to/frozen_research_bundle \
  --incumbent "$HEPTA_PRIVATE_INPUT_ROOT/CANDIDATE.json.gz" \
  --output /path/to/new_public_run \
  --private-output /path/outside/repository/new_private_run
```

公开云 wrapper 只携带源与协议；真实执行需要读取完整派生 fit53 checkpoint 作为私有输入，而非仅候选哈希，也不是 pocket4 resident Laya 的完整基础模型。最初的 private-dataset 上传路线在读取权限检查处受阻，不能声称上传成功；后续显式 kernel-source 路线拟复用已有私有输出，不需要新增模型上传。各路线的真实提交、挂载和执行状态以独立回执为准。协议中沿用的 source-fetch 说明仅描述历史公开源获取；WSP27 顶层 `private_complete_fit53_checkpoint_input=true` 记录完整私有输入的要求。

完整初始/最终向量、语义向量、逐行编码细节、候选 checkpoint 与补丁只进入协议列出的私有输出。公开输出限定为开始记录、原问题摘要、预检、后端调用前记录、搜索摘要、后验验证、结果、manifest、完成或失败回执。候选的 SHA、变化词数、误差标量和价值摘要可以公开，权重数组和逐词位值不能公开。

## 6. 结论可以延伸到哪里

通过预检只建立“同一个二进制数值模型在预声明容差内可接收此完整候选”，同时保留原机器前向和已知 law 的语义验证。通过后验门才建立本次实际序列化候选的已知 law 结果；不能从 solver 的 raw objective、dual bound 或返回码单独推导模型质量。

两种已知 law 的点检查不自动覆盖任意中间转移律、状态相关变化或真实环境。这里既没有重新验证未知 law，也没有把旧开发状态伪称新的泛化测试。WSP27 是宿主 Python/Fraction 加既有 C++ HiGHS 的规划与验证组件；此前 HIA solver、typed word patch、Bellman row 内核的执行证据属于各自目录，不能据此宣称本目录 MILP、完整模型前向或全局 NDU 已经原生 HIA 化。

## 7. 一手接口来源

- [SciPy v1.17.0 内置 HiGHS 子模块身份](https://api.github.com/repos/scipy/scipy/contents/subprojects/highs?ref=v1.17.0)；
- [SciPy v1.17.0 模型传入 wrapper](https://github.com/scipy/scipy/blob/v1.17.0/scipy/optimize/_highspy/_highs_wrapper.py)；
- [SciPy 内置扩展构建](https://github.com/scipy/scipy/blob/v1.17.0/scipy/optimize/_highspy/meson.build)；
- [固定 HiGHS commit 的 Python 绑定](https://github.com/scipy/HiGHs/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/highs_bindings.cpp)；
- [同一 commit 的 setSolution 实现](https://github.com/scipy/HiGHs/blob/222cce79a2bca866dbfbcd91b55da11336ae88f4/src/lp_data/Highs.cpp)。

每项来源身份和只读内省范围另存于 [interface 清单](evidence/interface/MANIFEST.json)，不会用一个未固定的“最新 highspy”页面替换本次真正执行的版本。


## 首选云路由的实际诊断与同协议后备运输

本节在真实科学调用前记录。原Kaggle请求的私有输入读取返回HTTP 403，明确缺少`datasets.get`权限；已有运行时只读诊断核对原task/account lease，未改变router或input ledger，没有计算submit。该权限阻塞仍开放。随后重新评价Colab，两个CPU账号ready，但当前router明确不支持Colab的private input manifest；没有把旧的认证失败当作最新状态。[公开投影](evidence/RESOURCE_ROUTE_REVIEW.json)

`host_runner.py`准备在ROG的task-owned隔离目录读取同一完整私有候选，核对98238-byte公开payload及其12个source成员，使用相同Python3.12、NumPy2.3.5、SciPy1.17.0、backend二进制身份、1CPU和120秒唯一MILP预算。它不生成Kaggle input attestation，不改科学源、原矩阵、输入、目标或门限。完整模型输入与输出继续留在私有artifact，公开结果须另行审阅后才发布。

这个运输变更尚不包含实际实验结果。后续host运行若完成，只能登记为ROG隔离执行，不能写成Kaggle或Colab成功；历史cold与此次warm也不构成同硬件计时对照。实际执行后原Kaggle请求不应再用于重复同一科学调用。

## 已有私有 kernel 输出的显式输入路线

进一步只读核对发现，同账号WSP26任务已处于COLLECTED，原Notebook version=1、remote COMPLETE、identity_verified=true，其输出正是本协议候选来源。现行HeptaCompute已支持`--kernel-source`，可将这个已获授权的私有kernel输出作为显式输入；该能力与新建dataset上传不同，原`datasets.get`权限问题仍保留。[KERNEL_INPUT_PROTOCOL.json](KERNEL_INPUT_PROTOCOL.json)在科学执行前冻结此路线。

新的`kernel_payload.py`仍只嵌入原12个公开source成员，不含模型字节或账号引用。它要求挂载目录恰好一个完整WSP26输出ZIP，核对178302bytes及完整SHA256，再检查唯一候选member的162369bytes与gzip SHA；科学代码随后独立复核canonical模型、支持、feature、原矩阵与全forward。参考Notebook引用保留在私有router intent中；实际数据身份由完整artifact哈希固定，不以“latest”引用本身代替版本证据。

此段冻结时原dataset请求没有compute submit，ROG后备目录和scientific-owner文件均不存在；科学调用总预算仍为1。新的kernel-input计划、原阻塞计划与未执行host备用不能被计成多个模型实验；后续真实状态只按执行回执登记。

### 实际提交仍待远端核对

新 kernel-input 请求通过 plan 后，于 UTC 2026-12-14 07:36:59 创建 provider ledger，submit 返回 HTTP 429 `RESOURCE_EXHAUSTED`。原 ledger 保守保留 `UNKNOWN / MAY_HAVE_BEEN_SENT / remote_effect_unknown=true`。在原 request/account lock 下读取原状态没有新增 submit；进一步对原目标进行 resume 身份核验，返回 HTTP 403，明确缺少 `kernels.get`。两种响应都不能当作远端任务不存在的证据。[完整公开投影](evidence/KERNEL_SUBMISSION_RECONCILIATION.json)

目前没有新的模型、MILP 或质量结果，也不能断言远端科学调用数为零。原请求不重复提交、不换账号，WSP27 host 备用也尚未启动，直至原提交结果能被可靠核对。此状态是具体资源/权限 blocker，不能记为数学不可行、模型失败、云端成功或已经闭合。与之不同，WSP28 是另一个已冻结的候选数值验证协议，不重复 WSP27 的优化问题。
