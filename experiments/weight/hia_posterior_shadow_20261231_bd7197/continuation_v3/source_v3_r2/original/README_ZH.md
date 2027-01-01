# 固定 posterior 字段的离线 HIA shadow 集成

这是准备中的独立事后组件资格单元，连接已发布的两个 HIA 原生库与两份已通过原 354 行/原 μ/实际 F32/预算 4 门的字段。源码准备不构成执行证据。只有新面板完整结束、独审确认身份和数值合格、源码与全部输入冻结、root 授权一次执行后，才能消费记录。

## 接口与原始组件

| 部件 | 本单元接口 | 已有证据的使用范围 |
|---|---|---|
| field96 | expected 384B、desired 384B、可读写 target 384B；高32位 ABI、低32位 Core | 已资格 HIA v8 ELF；原230次 native、41次 VM不计入本单元 |
| Q16 | parent/candidate 两组128个 f64le原子，共2048B；输出8B | 原55次资格只证明既定有限域内核；不移植原 image/speech law 的质量结论 |
| host exact oracle | 两个存储 law 的 Fraction矩及根式符号 | 对既有二进制浮点原子作精确符号检查，不替代 native |
| 固定 saved rows | 六族×128镜像对，1536行，Python int/int64 row_id | 保存的24个状态特征和24个joint posterior；不生成或推进模型状态 |

`NATIVE_REQUIREMENTS.json` 逐项固定原库、HIA源码、build、资格与两份 oracle 的 SHA/长度。原工具链 commit 为 `f33d8da316de8fdf27b504371f1a5310997ff548`；runtime 发布快照为 `aa8b72e8fd890363229709cb145a10df9bdcf3f1`。本单元不编译、不用 VM/NumPy 计算替代 HIA 库、不改 installed UNKNOWN 或旧 StrictReceiptBackend。

## 来源与执行入口

1. 由完整 fresh 外部独审提供 `review_pass=true` 及 `shadow_bindings`。该值只表示终态、身份、机械与原数值资格通过；原12任务质量门另列，允许任务失败但记录仍有效。
2. 按 `INPUTS_TEMPLATE.json` 补齐实际绝对路径、SHA、长度、独立 run_id 和明确的 `execution_provider`（`LOCAL_OFFLINE_CPU` 或 `ROG_OFFLINE_CPU`）。必须保留原三个NPZ、完整4/2/2数组库存和重复prior逐字节相等；两候选字节不改。外层freeze与transport终态使用已获独审认可的白名单公有投影，私有 launch nonce 不进入发布包。
3. 先只读审 `shadow_contract.py`、`shadow_native.py`、`run_shadow.py`；随后运行元数据入口 `python freeze_shadow.py --inputs INPUTS.json --output-freeze SOURCE_INPUT_FREEZE.json`。它只校验完整资产及 ZIP 成员身份，不解码一条 EPISODES、不导入 NumPy、不调用 native/model。
4. root 另外授权独立执行身份后，在明确 LOCAL 或 ROG 的合格 Linux x86-64 进程调用 `python run_shadow.py --execute-once --inputs INPUTS.json --freeze SOURCE_INPUT_FREEZE.json --freeze-sha256 <实际64位SHA> --output-directory <全新目录>`。进程限1 CPU、AS512MiB、NumPy2.3.5、所有 BLAS线程为1，外部超时180秒；内科学120秒，100秒停止新增工作，为恢复/封存留20秒。不自动重试或执行中增加预算。当前远端 tunnel 断开，root 已允许单独冻结 LOCAL 备用，仍须等 fresh 独审与本单元执行授权；不得称其为 ROG、Colab 或 installed-worker 成功。

完整输入审查先读外部独审，再读取任何压缩记录或科学ZIP。外部独审用10个 `fresh_*_sha256` 绑定 artifact、RESULTS、EPISODES、CHECK、execution、inner freeze、实现protocol、预声明protocol、outer freeze和transport终态；loader随后直接复核原执行链、数值资格、源文件和ZIP字节。完整SHA与元数据冻结是内容身份，不冒称新的Git提交。

## 实际 target、计数与恢复

每表示只分配一个带 canary 的 target，初始化parent。每次读出直接建立该内存地址的 F32 view，然后保留 `design @ promoted_F32.T` 两个 F64 dot，再 row1−row0。parent/staged/restored各1536次，完整单元9216个额外缓存 head readout、18432个dot、4次field96；Core状态forward仍为0。每行保存实际 score、精确Fraction分数、gamma99绝对项界与196个最小subnormal项、原保存score、判决、字段SHA、generation和target地址。这个界只覆盖保存features的读出算术，未补上模型状态本身的误差包络。

调用方独占、串行，三个borrow真实存活且不重叠。stage/restore成功必须有native返回、全384B SHA及canary一致；host generation才推进 `0→1→2`。它不是atomic/CAS、崩溃安全事务或生产owner。若native已写但日志/确认步骤失败，generation不代表当前内存；结果明确另记读回的parent/candidate/other字节状态与未确认transition，不假报恢复。已确认stage后的常规数值失败执行精确parent restore；停止新head/law消费并保留部分调用数。进程死亡/native trap可能部分写，不能靠此原语保证恢复。

## 独立定义的 law 与不可改门

每族每pair正确数 `c∈{0,1,2}`，`Y=float(c/2)−1.25`。组合law为同pair-index六族正确数之和 `s`，严格按 `float(s/12)−1.25` 的顺序存储；它是人工配对组合，不是场景mixture、内部电路发现或真实交易NDU。每个law完整保存128个f64le值/hex/SHA、理想有理值、逐原子舍入差。Q16及精确oracle只资格该存储law，不把其符号外推到数学实数law。

H/E各六族和组合共14次Q16调用；检查返回与完整64位packed结果、readonly输入、canary和host整数oracle一致，明确方向还须匹配精确存储law符号。原12任务门保持原结果。只有12门全部通过、全部身份/数值/target/restore资格通过、H/E组合law各得Q16明确改善，`shadow_pass`才为true；uncertain、任何质量失败或技术失败均拒绝。平均value不覆盖原static≥+5pp、dynamic≥−2pp失败。

所有正常完成的结果包括拒绝都最终恢复parent，production_adoptions恒0。输出为create-only `RESULT.json`、逐head gzip、native收据、14份law及汇总、源/输入冻结、≤32MiB ZIP。计划计数不代替实际计数；原289条host收据、55/230资格不重复记账。完整目标仍缺少生产owner、持久journal、崩溃恢复和真实模型/交易端到端收益证据。
