# WSP24：固定9维、10 RHS的HIA原生求解与QVI接线

本例提供一个实际编译并执行的9×9 LDLᵀ内核：**一次分解解10个右端项，全部成功后才输出90个binary64词**。它接收已经形成的normal matrix，不添加隐式ridge。原7维实现保持不变，既有软件binary64算术库的75,080次基础检查没有重复。

数值资格覆盖24个矩阵、240个RHS、564个拒绝条件，全部通过。由于执行环境重置，首次完整带时间戳的协议及逐案例JSON丢失；核心源码、机器码和完整build receipt已恢复为原SHA，随后执行了明确标记的恢复资格。**这两次运行是同一组案例，不能累加成48个新问题或新的模型质量证据。**

实际QVI的两个Gram/RHS包已经完成首次原生联通：2次矩阵分解、20个RHS，两个候选各精确修改90个head词，前806bytes不变，同一HIA word-patch原语的inverse恢复完整1526bytes。两parent的全部fit/development/test缓存样本上，HIA与本地NumPy、上游direct、上游GD均为零argmax差异。**两个直接解候选的分类质量都低于各自parent；原生求解正确没有消除目标错配。**

## 文件与证据

| 文件 | 作用 |
|---|---|
| [solver.pseudo](solver.pseudo)、[solver.hepta](solver.hepta) | 可审阅算法与实际编译HIA源 |
| [contract.py](contract.py)、[api.py](api.py) | 有限布局、位包与hash-bound FFI |
| [build.py](build.py) | 固定compiler、导入AST等价、直接机器码发射 |
| [qualify.py](qualify.py)、[PROTOCOL_FROZEN.json](PROTOCOL_FROZEN.json) | 固定数值门、当前恢复运行的协议 |
| [qualification.json](evidence/qualification.json) | 当前实际恢复资格的完整逐案例结果 |
| [build.json](evidence/build.json) | 与重置前字节完全相同的构建收据 |
| [RECOVERY_RECORD.json](RECOVERY_RECORD.json)、[RECOVERY_VERIFIED.json](evidence/RECOVERY_VERIFIED.json) | 原观察、丢失边界和恢复核对 |
| [独立只读审阅](evidence/INDEPENDENT_REVIEW.md)、[审阅回执](evidence/READ_ONLY_CHECK.json) | 内存布局、算术依赖、RHS隔离的独立检查 |
| [MATH_NOTES.md](MATH_NOTES.md) | 实数分解、有限精度、支持范围与gauge推导 |
| [QVI_INTEGRATION_FROZEN.json](QVI_INTEGRATION_FROZEN.json) | 恢复后的实际QVI接线绑定，原计划哈希另行保留 |
| [qvi_integration.py](qvi_integration.py)、[qvi_support.py](qvi_support.py) | 原生solve→宿主fold→原生apply/inverse→缓存feature读出 |
| [audit_qvi_origin.py](audit_qvi_origin.py) | producer完成收据、候选seal与输入文件的只读来源核对 |
| [qvi_origin_audit.json](evidence/qvi_origin_audit.json) | 实际10个输入文件的逐字节身份核对，候选封存链通过 |
| [qvi_input_binding.json](evidence/qvi_input_binding.json) | 首次实际native solve之前固定的输入哈希，不含参数 |
| [qvi_integration.json](evidence/qvi_integration.json) | 两个实际QVI包的首次native solve/apply/inverse和缓存行为结果 |

## 已确定的身份

| 对象 | SHA-256 |
|---|---|
| 实际HIA源 | 4c33c2c5e26d24d21e2d9dbb77d53ec8db9e019666f155af4cd1227521cad3bc |
| 实际9D机器码 | 01682f43361e53ad882120a82effb3d35ff545d64b3ff41f07d12dfb8ea05020 |
| 完整build receipt | cb8c360a4134c3ddacaad04388c45f51700f237bf1ee8974d4cb3df73325c454 |
| 当前恢复数值协议 | e11c7781aff60d29aa93d87331fde2a70d6d54527bc39ac9bf57b5d674101021 |
| 当前完整恢复资格JSON | 91e6ba61b47889fc0a7149cfaeecd6ba4a54c787fdf24a32321f2ea5834a5f66 |
| 当前QVI接线恢复绑定 | 57813fb0bd2442ca6fb68a7b979f319ccd0bbd59c26c8a6e02feefeac5c3ad4e |
| 首次实际QVI原生联通结果 | df8ffd850da1d1ff5945553feaffaaa0a66b853df51672aaa441dd41e8a212ec |

Compiler来自 [Hepta固定commit](https://github.com/TrillionniumFoundation/Hepta/tree/4eb5d1242f49745f5bceb2134e2db5f189952478)。源码共18个函数、757个operation，直接发射Linux x86-64机器码，外部linker参与链接。Python负责authoring、编译编排、FFI与验证；原生solve内没有Python、Rust数值回调、BLAS或primitive F64。它使用固定HIA整数指令实现的软件binary64。

导入的14个算术/字节函数经过AST可逆重命名检查；独立审阅还逐函数核对逆映射后的完整文本。既有库源与原scalar资格收据均固定。此前有限样本的通过不是整个IEEE754库或compiler refinement的形式证明。

## 输入与拒绝行为

| Buffer | 精确长度 | 含义 |
|---|---:|---|
| Input | 1368 bytes | A81词row-major，加B的10个连续9词列向量 |
| Output | 720 bytes | 10个9词解，RHS-major |
| Scratch | 1512 bytes | L、D、当前y和全部10个解 |

全部words为little-endian。Python API接收A9×9、B9×10，明确把B转置打包，输出转回delta9×10。API先校验冻结build receipt、真实共享库和receipt内image哈希。

171个输入词先验finite与精确数值对称，允许正负零相等。每个pivot和中间值均检查；非正pivot、nonfinite或extent错误失败关闭。成功返回720，invalid返回0xffffffff，非正pivot返回0xfffffffe，非有限中间运算返回0xfffffffc；其他ABI错误状态也要拒绝。

只有全部十个RHS成功才写外部output，因此最后一个RHS失败仍保持全部output原字节。Scratch可有部分修改。这里的承诺要求有效、不重叠、无并发修改的buffers，不是生产存储事务或crash rollback。

## 实际数值资格

| 项目 | 当前恢复运行 |
|---|---:|
| 矩阵 / RHS | 24 / 240 |
| 拒绝条件 | 564，全部保持output |
| 相同输入、不同scratch初值 | 输出全部相同 |
| 同序hardware binary64 LDLT | 全部逐位相同 |
| 最大native精确Fraction后向误差 | 1.002×10⁻¹⁶ |
| 最大NumPy LU精确Fraction后向误差 | 1.921×10⁻¹⁶ |
| 最大NumPy Cholesky精确Fraction后向误差 | 2.084×10⁻¹⁶ |
| 新的基础scalar重跑 | 0 |

案例包括带bias的设计矩阵、rank-one加ridge、subnormal diagonal、signed zero、十个不同RHS、1e−200至1e200尺度以及约1e10条件数。每列残差对存储输入/输出以精确Fraction计算，门固定为2e−13。另用NumPy LU/Cholesky独立算法和同序hardware arithmetic对照，不能把同序参考单独当作独立算法证明。

Native与NumPy最大的相对参数差约3.79e−7，符合预定condition-scaled门。小后向误差不推出参数逐位相等、near-tie动作一致或模型质量提升。当前恢复资格约0.340秒，包含Fraction与参考工作；原观察约0.426秒。二者均不是吞吐、训练加速或能耗benchmark。

## 重置事故与恢复范围

重置前已经观察到24/240/564通过，并保存过源码、image、build receipt、数值协议、结果及QVI计划的哈希。Scratch与tmp执行环境随后被重置，未推送文件和编译目标丢失；只有少量稍后写入的来源审计文件被根代理保全。

重建后HIA源、机器码、完整build receipt三者全部等于原哈希；qvi_support原schema/fold源码也恢复为此前观察的哈希。原带时间戳协议和完整数值JSON没有足够原字节恢复，因此保留其旧哈希及工具回执摘要，另外生成新的恢复协议与完整资格。没有伪造旧时间戳、逐案例结果或“原文件仍在”的声明。

恢复word-patch时还遇到一次tmp满盘，失败发生在发射object写入阶段，没有执行模型或native参数修改。失败记录见 [WORD_PATCH_RECOVERY_ENOSPC.json](evidence/WORD_PATCH_RECOVERY_ENOSPC.json)。改用task-owned目录后，word-patch image再次等于原已资格化哈希；没有改算法或清理其他任务目录。核心源码与机器码已另行create-only备份到持久主机。

## QVI 90词接线的固定含义

上游研究科学协议SHA为a5d1048606acb94f099cc7f75e8d853eaff53c77e5489773a417454a4f239d23；两个parent是独立先前训练的raw与anchored模型。当前native backend只接full90词normal equations，不把bias-only10词或physical-weights-only80词的不同问题冒充为同一9D解。

TRAIN-only形成μ/s和X=[(f−μ)/s,1]。Theta0按类中心化仅用于目标R=(onehot−0.1)−XTheta0。A已包含0.001I，直接交HIA。宿主将delta折叠成dW=delta[:8]/s、db=delta[8]−μdW，并加到原parent head，保留原common-class gauge；represented update为零时保留原word bits。

现有HIA word-patch只允许payload indices76至165，前806bytes（header+76个physical词）完全不变；同一primitive inverse需恢复完整1526bytes。完整模型schema、源身份、fold、持久化仍属宿主工作。成功与失败都不触及生产模型指针。

行为复核固定使用fit5999、development1495、official test3498的既有feature cache。主要metrics沿原NumPy oracle的64-row batch表达式；同时报告与宿主逐项累加的差异，避免把head累加舍入全部归给solver。没有重新提取physics、执行GD或按test结果调门；所有logit/argmax差异照实保留，不要求必为零，也不新增一个择优质量臂。

Ridge优化的是标准化delta的固定二次目标，含bias。它不等于原full166交叉熵训练，更不等于NDU或交易价值。未知环境、全局控制、完整原生forward及生产回滚都不在本例的证明范围。

## 实际QVI联通结果

来源审计检查了producer的COMPLETE、MANIFEST、RESULTS和CANDIDATES_FROZEN之间的哈希链，并逐字节核对实际使用的10个文件。上游八个候选在读取official test之前全部封存。科学结果的SHA为ebf1e7dc1ce55aa3ba21a9cc7bd9df17b7ea59d070ca470d0b2e4abe0dac57c2。这里新增的native恢复绑定形成于云端科学运行完成之后，原pre-packet计划的完整时间戳文件已在重置中丢失；因此本节是已有固定backend的数值复核，不能包装成一次新的预注册效益试验。

| 数值或写入检查 | trained_raw | trained_anchored_folded |
|---|---:|---:|
| 矩阵条件数κ₂ | 1100.014 | 398.332 |
| HIA精确Fraction后向误差 | 4.3202×10⁻¹⁷ | 4.2407×10⁻¹⁷ |
| HIA相对本地NumPy解的最大参数差 | 2.7830×10⁻¹⁴ | 7.3706×10⁻¹⁵ |
| 冻结的相对差验收界 | 1.5632×10⁻¹¹ | 5.6606×10⁻¹² |
| 实际修改head词 | 90 / 90 | 90 / 90 |
| HIA与本地NumPy不同bit的head词 | 88 / 90 | 88 / 90 |
| 原806bytes前缀保持 / 完整1526bytes逆向恢复 | 是 / 是 | 是 / 是 |
| 三split合并，HIA与本地NumPy最大logit差 | 4.1884×10⁻¹⁴ | 5.8398×10⁻¹⁴ |
| 三split合并，HIA与上游direct最大logit差 | 3.0421×10⁻¹⁴ | 6.2617×10⁻¹⁴ |
| 三split合并，HIA与上游GD最大logit差 | 1.1173×10⁻¹¹ | 4.4189×10⁻¹¹ |
| 对上述三个后端的argmax差异 | 全部0 | 全部0 |

两个parent各有10,992条缓存样本，分割为fit5999、development1495、official test3498。这里的零argmax差异只覆盖这些既有样本，不证明所有可能输入的动作一致；88个词的bit差异也说明不能把native候选SHA写成NumPy候选SHA。Native写入的精确对象是该native解经已声明宿主fold形成的候选，而不是另一后端恰好相同的浮点参数。

Native候选SHA分别为68eaebb0e24a47728af9496d4555919130db70da040bb2c5f71d66eb985bd2d0和dcb9e983ec19fdec1a9b6fd81784022751bcfe1432e8c8753d9c7a3c4e4e1fc5。逆向得到原raw和anchored完整SHA；输入源文件在联通结束后再次核对，全部未变。Native apply/inverse共4次，完整函数联通约0.188秒，包含宿主Fraction、模型schema、缓存读出及参考计算，不能解释为HIA纯计算时间或训练速度倍数。

### 保留的负质量结果

| parent | 原模型test正确 / 3498 | HIA/direct/GD test正确 / 3498 | 原模型test交叉熵 | HIA test交叉熵 |
|---|---:|---:|---:|---:|
| trained_raw | 2522（72.0983%） | 2414（69.0109%） | 0.972812 | 1.975826 |
| trained_anchored_folded | 3071（87.7930%） | 2752（78.6735%） | 0.419688 | 1.920703 |

Fit与development也出现下降，完整分割和Brier分数保存在首次联通JSON。上游GD与直接解的分类预测一致，其本次精确后向残差约2.50×10⁻¹³和2.28×10⁻¹³；报告照实保留，不能套用native直接解验收门而删掉GD臂。GD自身有上游固定的停止条件；本模块没有新增梯度步骤。

这组结果支持一个具体判断：把同一固定二次问题从宿主数值库迁入HIA，保持了该实验内的预测行为，却没有把二次拟合目标变成分类交叉熵或全局价值目标。直接解和迭代训练都可能精确地优化一个对下游能力不合适的目标。需要改变目标、表示或控制语义时，应另立科学问题和冻结验证，而不是根据本次test表现改ridge或挑参数。本模块没有采用任何候选，也没有修改线上模型。

## 重放与发布约束

资格和联通入口均使用create-only协议/结果，并校验实际image与源码。恢复freezer明确要求原source/image/build receipt身份；它是本次固定环境的恢复合同。新的构建路径或平台如果改变receipt/image，应新建独立qualification协议并保留差异，不覆盖或放宽这里的记录。

实际QVI重放顺序为先运行audit_qvi_origin，再调用qvi_integration，显式提供science protocol、producer RESULTS、私有data directory、两个已绑定native targets、仓库外全新private output和全新report。原完整packet、features、参数位和候选模型均不进入公共目录。公开包只保留源码、证明、收据、聚合误差及哈希。
