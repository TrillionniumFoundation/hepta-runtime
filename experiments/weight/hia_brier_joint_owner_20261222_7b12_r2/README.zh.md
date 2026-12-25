# HIA Brier / Action 投影与完整参数 owner：恢复版 r2

本目录提供真实 HIA 区间核、独立参考和既有参数 owner 的可执行接入。原临时 scratch 在发布前消失，r1 新增源码及完整本地回执未能逐字恢复。因此这里是**新源码、新 hash、新功能资格的 r2**；不把重写代码当成旧源码，不复用旧执行回执认证新程序。原 Colab 科学归档、模型候选和抽样完全保留，r2 没有重跑科学实验。

所有 r2 源码先持久保存到授权 ROG 实验目录，再执行资格并制作发布包。源码使用固定 Runtime c0ebbf8039515e6e705a06bed2ac95a5060e5112 的 Builder、SnapshotOwner v2 与 word patch；编译器复用现存 Hepta 329f2fa161091262ae6f24bff91256a66047e4f5 的 496 个逐 Git blob 核验文件。没有新建全仓克隆、改编译器规则或更换默认线上 backend。此版本边界不同于已丢失 r1 使用的 1e72dae，记录在 COMPILER_IDENTITY.json。

## 组件与职责

- native/generate_hia.py 生成 v9 asm.v1，原始 assembler / Core admission / x64 emitter / GNU ld 生成实际 ELF。
- native/qualify_native.py 用独立 Python 参考、只读输入映射和输出 canary 检查真实 native 调用。它不以 Python 结果代替 HIA 运算。
- owner/qualify_owner_r2.py 通过正式 HIA worker 完成 context、candidate、verify、emit、encoding、evaluate、adopt，并取得隔离 slot 的 lease。
- owner/wsp_parameter_owner.py、word_patch.py、word_patch.hepta 是固定 upstream 原件；质量回调和参数可变域由新接入程序负责。
- owner/quality_contract.py 重新核对原始归档 manifest、候选冻结和 action seal，读取原始 PMF；没有模型推理或优化器调用。

目标参数对象是 Hepta Neuron E6 的 196 个 F64 readout word：row-major w2[4,48] 后接 b2[4]。Belief 可变域为 **144–191 与 195**，另 147 个 word 受保护，禁止静默重排为旧 READ49 的 49–97 域。此对象不是 Pocket4 财务模型的完整 checkpoint，也没有接管其 encoder、optimizer 或训练 epoch。

## 数学与策略合同

设旧概率 p0，未知 Bernoulli 参数 q 位于可信区间 [l,u]。Brier 差为 (p-p0)(p+p0-2q)，对全部 q 非增的集合为：

| 条件 | 保护区间 |
|---|---|
| p0 < l | [p0,min(1,2l-p0)] |
| p0 > u | [max(0,2u-p0),p0] |
| l ≤ p0 ≤ u | {p0} |

宿主对精确有理边界向内转换为 F64，并保留必要的开放端点。原生核只求给定 Brier 区间、动作区间和 [0,1] 的交及投影。q 的来源、有效范围、版本与动作语义必须由上层绑定。逐状态可行不证明共享 49 参数可实现所有目标。

实际保存状态的 q 来自 checkpoint public bank[7] 加向外数值余量；它不是统计置信区间。32 行被选作互操作资格，不是新的独立确认集。

必须保留反例：p0=.4、q=.48、请求 p=.55，四个固定分数 (0,-1,-1,-1)，终端分数 (-g,g)，g=2p-1。仅 Brier 保护会输出 .55 并选更差的 Call；加闭约束 p≤.5 会输出 .5 并在 first-legal 平局中选 STOP；严格 p<.5 才输出 nextafter(.5,-inf) 并保持 Put。内核正确不能替代 NDU、CVaR、停止时刻、成本或通道语义验证。

## 原生接口

Linux x86-64 borrowed readbuf / mutbuf；输入头及每行均64 B，行数1–10,000。输入头八个小端u64为 BAPIN001、1、rows、expected_rows、64、64、0、0。每行依次为六个 F64 parent、requested、brier_lo、brier_hi、action_lo、action_hi，再接 flags 和 reserved u64；flags bit0/bit1 表示动作下/上界开放。

先验证全部输入再写输出。返回0为完整计算；10/11/12为短头、头部/计数或长度错误，1000+i为第i行错误。坏输入保持输出填充值。拒绝 NaN/Inf，要求父值位于[0,1]且属于所给Brier区间；-0规范为+0。

输出头为 BAPOUT01、1、rows、accepted、empty_real、empty_f64、64、1。输出行是 status、candidate、lower、upper、open_flags、feasible_lower、feasible_upper、changes。status0才能消费candidate；1为实交为空，2为实交非空但无可表示F64。r2对status1的两个feasible字段填零，拒绝候选均填零；这些占位不是合法修改。changes bit0/bit1分别表示相对parent/requested有变化。

## 复现

编译器、科学输入和输出路径均由CLI明确传入。现存固定编译器的完整源码清单保留在私有资格目录，公开 COMPILER_IDENTITY.json 记录其hash与来源。另一个干净固定Git checkout可生成自己的清单：顶层 provenance 记录commit，files按相对路径映射到 {bytes,sha256}。不得冒用本轮清单hash。

    python3 -B -E -s native/qualify_native.py --compiler /path/to/pinned/Hepta --compiler-identity /path/to/source-identity.json --actual /path/to/frozen/actual_hia_rows.json --output /path/to/new/native-output

    python3 -B -E -s owner/qualify_owner_r2.py --compiler /path/to/pinned/Hepta --compiler-identity /path/to/source-identity.json --evidence /path/to/original/full_scientific_evidence --archive-manifest /path/to/original/archive_manifest.json --interval-result /path/to/native-output/RESULT.json --output /path/to/new/owner-output

输出目录必须新建。实际32行、参数体、原始PMF和封存清单属于私有科学归档；发布回执不会使这些私有输入自动公开。详细本轮结果见 QUALIFICATION.zh.md。

这是受约束的原生计算与可恢复参数所有权接入。自主电路解释、共享权重最优规划、生产loader绑定和完整NDU认证仍需要进一步证据。
