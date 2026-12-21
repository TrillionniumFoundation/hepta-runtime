# Q147/H48 行构造器：36 项功能验证与真实 319 状态验证

## 完成结果

原先仅发布源码的 `c9267703b692a9cfdf3ca4a5069b9c8d2a4aa85f` 现在已有实际编译和执行结果。原始生成器、12 个源模块以及 52 件研究版 F64 编译器全部按原 SHA-256 读取，没有改动它们的实现。新增的是可复现的执行驱动和证据。

同一个 HIA 原生函数完成了两组验证：

| 验证 | 实际范围 | 结果 |
| --- | --- | --- |
| 原固定功能矩阵 | 36 次调用：18 个正常例、18 个拒绝例；正常例共 336 状态、1,008 行 | 36/36 通过；与独立整数/Fraction 参考逐字相同 |
| 原真实 checkpoint | 父模型 `563ac58c…`，完整 319 状态、957 行、147 个头参数 | 一次原生调用通过；832,016 字节输出与原保存缓存完全相同 |
| 原逆加法接口 | 192 个初始 bias、9,024 个后续 product、8,901 个 prefix 输入 | 返回同一个原 18,117 请求 tuple；全部输入依赖匹配 |

第二组使用真实保留 checkpoint、原先执行 Actor 时保存的 H48、原 STOP/Call/Put、世界合法动作 mask 和固定状态顺序。完整父模型与其他保留模型的非 Q 字段按原始数字字面量比较；147 个父 F32 参数逐个精确提升为 F64。原 59 个输入、producer 结果、独立进程终态、归档及原 319 状态证据都经过既有完整字节读取器验证。

这些结果把 Q147 解析规划所需的行构造从宿主算术移入实际 HIA 机器码。它们证明这一条原生接口在上述输入上的正确性；模型收益、跨世界 NDU 改善和 checkpoint 采用仍由完整策略评估负责。

## 原生执行内容

每个状态、每个 Q 行按原顺序执行：

\[
p_k=\operatorname{RN}_{64}(w_kh_k),\qquad
s_0=+0,\quad s_{k+1}=\operatorname{RN}_{64}(s_k+p_k),\qquad
Q=\operatorname{RN}_{64}(s_{48}+b).
\]

机器码输出 48 个乘积、49 个前缀、bias、完整六动作分数、先合法动作优先的竞争者，以及按动作顺序区分严格/非严格的分数阈值。乘法和加法分别舍入，bias 最后加入。生成代码没有 FMA、BLAS 或外部浮点函数依赖。

36 项矩阵实际比较了 48,384 个乘法和 49,392 个加法。真实 319 状态新增 45,936 个乘法和 46,893 个加法。固定矩阵覆盖 signed zero、subnormal、半格 ties-to-even、相消、分离乘加、bias 顺序、参数范围边缘和最大 N=319；拒绝矩阵覆盖 header、extent、commitment、generation、NaN、Inf、mask 与末状态错误。

全部输入使用各自只读 mmap；输出比较包含前后 canary 及完整映射页。全部拒绝例保持初始输出原字不变。返回值按完整 u64 检查，高 32 位必须为零。功能矩阵交替使用默认 MXCSR 与非默认舍入/FTZ/DAZ 初态，所有原生调用恢复调用者 MXCSR，驱动最后恢复自身初态。

## 构建与耗时

原研究 profile 为 `hepta.hia.program.fp64_words_research.v1`。当前 live 服务的整数 profile 没有更改。

| 产物 | 字节数 | SHA-256 |
| --- | ---: | --- |
| 生成 HIA 文本 | 23,089 | `b36cbad315dfdebd5d97b3b1afb3386d73834275ef202dd386e5f97ed9c11088` |
| 原生 ELF | 38,432 | `02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739` |
| 真实完整输出 | 832,016 | `ed9a79a5945e218deace108859427526371cd170cc39678acdacde6508d9fbd6` |

功能验证含一次文本生成、一次 assemble、两次 emit（第二次由 compile wrapper 复核）、一次共享库 compile/link，以及固定 36 次参考和 36 次原生调用。唯一公开入口是 `hia_fixed_q147_rows_v1`；三个 helper 保持内部调用。

实测构建墙钟 1.032 秒；整组功能验证 CPU 2.887 秒、墙钟 3.655 秒。真实 319 状态的原生函数用时约 1.945 毫秒；包含原件恢复后全部来源验证的该阶段墙钟约 3.105 秒。这些是本次主机测量，没有把它们解释为训练速度提升或模型收益。

执行主机为 Linux x86_64、CPython 3.12.16、glibc 2.41。构建使用原 Python HIA 汇编器和直接机器码后端，GNU ld 仅链接已生成的对象。此次没有 Rust 或 MCP 源文件变更，不需要为这项独立研究程序重建 Rust runtime；实际生成、链接、原生执行和完整输出验证是此项变更的验证路径。它也没有被描述成自举编译器或完整运行时都由 HIA 实现。

## 复现

恢复如下原件，检查完整归档 SHA 后解包：

1. 原 F64 编译器包：`HeptaRuntime_Q147_F64_Functional_Gate_Execution_Preparation_20261220_v1.private.zip`，307,195 字节，SHA-256 `8dc498739b1d857abd4af3fe2911cefdb2f5831ef2258a0a89fb86570f5bb6f7`。其 `compiler/` 是原 52 件编译器。
2. 原真实输入包：`HIA_Inverse_Add64_Real18117_Frozen_Preparation_20261221.private.zip`，8,172,906 字节，SHA-256 `d8913943e186b6b0d0d05bacc94db30ee2c13f40a4f7933b486960407cf2de1c`。它的 `inputs/003_Hepta_All147_Local_Actual_Full_Originals_20261221.private.zip` 包含完整 169 个原件，SHA-256 `1fff3e652b01415cb1899a7d2d89a098f0c2885d74a8c3cee1de4ee45386f639`。

两个驱动使用新输出目录，拒绝覆盖已有结果：

```bash
python -B qualify_rows.py \
  --source /absolute/hepta-runtime/experiments/weight/hia_fixed_q147_rows_20261221_v1 \
  --compiler /absolute/recovered-compiler/compiler \
  --output /absolute/new-functional-run

python -B qualify_real_rows.py \
  --all147 /absolute/recovered-all147 \
  --inverse-preparation /absolute/recovered-real18117-preparation \
  --source /absolute/hepta-runtime/experiments/weight/hia_fixed_q147_rows_20261221_v1 \
  --build /absolute/new-functional-run \
  --output /absolute/new-real319-run
```

真实驱动的 `ELF_SHA` 固定本次 38,432 字节产物。工具链生成的文件若与该原件不同，应先解释差异并独立验证；不能仅通过改写 SHA 将另一产物标成既有资格。

完整私有交付包括两个原始依赖归档、原行构造源码、两个新驱动、HIA 文本、对象/ELF、所有调用前后完整映射页、期望字节、逐调用状态/时钟/MXCSR，以及原件绑定记录。公开仓库保留源代码和简明结果，原 checkpoint 与原始内存证据保留在私有归档中。

## 剩余接口

原 18,117 次逆加法已经在先前任务实际执行；本次没有再次调用它，也没有把保留返回伪装成新返回。本次新增的是全部上游输入与原生行构造结果的逐字衔接。全 147 族规划器的 allowed-set 聚合、跨世界的共同 NDU 价值约束、实际部署 owner 和 agent 候选选择仍需各自完成验证。当前模型的 BLAS 执行路径与此逐步 RN64 profile 的行为对应也不能由这一组算术验证自动推出。
