# 真实 PRICE adapter：HIA F32 原生 apply／undo 完成报告

## 已完成的结果

一个在先前模型实验中未通过质量准入的真实 PRICE direct adapter，已经在隔离本地环境完成一次原生 apply、一次原生 undo。修改后的整个 **9,988 字节**与预先固定的候选逐字相同；逆向后的整个 **9,988 字节**与原始 source 逐字相同。两次调用的完整 uint64 状态都是0，输入及首尾 canary 保持不变，每次调用前后完整32字节 fenv 也保持不变。

本次闭合的是既有权重修改的原生执行与恢复。它没有改变候选的模型质量标签，没有线上替换，没有新的模型前向、encoder、拟合、梯度更新或收益实验。`quality_admission=false` 和 `production_eligible=false` 均保留。

## 固定对象与字节覆盖

| 项目 | 实际身份或数量 |
|---|---|
| Source 完整文件 | 9,988 B；`94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0` |
| 既有无保护 direct 候选 | 9,988 B；`c62fbeb499eac5cee1b5a85c39ae7ef11ebc330a3777777672d9498f61857fda` |
| 原样保留的 safetensors 头 | 472 B |
| 完整数据区 | 9,516 B；2,379 个 F32 词；六个 tensor |
| 实际修改 | `model.scorer.3.A` 的768词、`model.scorer.3.B` 的1词；共769词 |
| 完全不变的四个 tensor | scorer.1 的 A/B、act_head.2 的 A/B |
| 原生输出重建后 SHA | 等于上述候选 SHA |
| undo 重建后 SHA | 等于上述 source SHA |

Host 先核完整来源 SHA、容器头、所有 tensor 的 dtype/shape/offset，以及每条编辑记录的 before/after 原词。它保存原472B头，只把原生返回的完整payload接回头后，因此完整容器比较不依赖重新序列化碰巧得到相同布局。

**本次使用现存已资格 ELF，没有重新编译。** ELF为30,240B，SHA `3ac3e57db0fef9554afe123319bd879af4c007f5bf0b7c5283dea2fe99f77ec5`，导出 `hia_f32_scatter_undo_v1`。其原27例资格、完整源码和原始结果由原归档恢复，未再次调用这些fixture。

## 实际执行路径

一次owner先核精确协议、独立release、Library预存证据和全部输入。worker以独立、互不相交且带canary的buffer调用既有内核。第一次输出包含编辑后的payload和逆向记录；host将其完整重建为候选并逐字比较。

第二次输入使用**第一次实际返回**的逆向记录与编辑后payload，切换direction。它没有从外部另造“理想undo”替代实际返回值。第二次调用后，host重建并比较完整原文件，同时重新检查原始输入身份。两次原生结果还分别与原整数reference比较，原调用本身的记录完整保留。

独立保存结果复核器只读取文件、解析整数记录和计算SHA。它再次核对18个原产物、106,085B内容，验证正向及逆向包、原生输出、完整文件与原source/candidate之间的所有字节关系。该复核器不加载ELF，不导入模型框架，不重复任何原生或模型调用。

## 实际计数与成本边界

| 操作 | 实际次数 |
|---|---:|
| 目标ELF加载 | 1 |
| 原生apply／undo | 1 + 1 |
| 整数reference | 2 |
| 调用前后完整fenv读取 | 4 |
| 完整候选比较／完整恢复比较 | 1 + 1 |
| 编译／原27fixture重跑 | 0 / 0 |
| 模型前向／encoder／拟合／梯度更新 | 0 / 0 / 0 / 0 |
| 质量评分／生产文件写入 | 0 / 0 |

完整回收的child CPU为 **0.284699秒**，`wait`峰值RSS为 **28,090,368B**。owner自身记录的CPU片段为0.040830336秒、wall片段为0.324436372秒；最外层工具观察wall为0.426303844秒。

这些时钟有明确边界。owner在初始依赖检查和部分元数据写入之后才开始自身采样，并在最终terminal/manifest/退出前结束；因此owner片段与child CPU的和只能称为测得小计，不能冒称完整进程CPU。worker内部CPU/wall又包含在child中，不能再次相加。本次不据此宣称原生相对训练的速度优势。

资源合同没有扩张：owner/worker各自10/11 CPU秒、256MiB AS、单文件1MiB；worker20秒wall、owner等待30秒及最多5秒清理，外层40秒TERM、最迟45秒KILL。RSS128MiB是监测和峰值验收门，**不是cgroup硬限制**。输出门为4MiB/最多40文件。实际未触发清理、身份失配或超时。

## 质量阴性结果完整保留

该固定候选来自已完成的Phase B：480条已曝光历史PRICE行上，raw命中仍为 **28/480**，与NOOP的480个答案完全相同。有效权重范数通过，但480/480的PRICE 8ε点保护失败；ACT 8ε本身没有失败。旧ACT40上的联合保护失败也保留。

本次没有重新计算这些质量结果，也没有利用原生成功把候选升级为合格。相应质量证据见固定提交 [b668336c34cf3e861e803c9448a631c3dde533a9](https://github.com/TrillionniumFoundation/hepta-runtime/tree/b668336c34cf3e861e803c9448a631c3dde533a9/experiments/weight/laya_price_readout_20261220_4e1f/phase_b_fixed14_20261221_r2/completed)。这些480行不是新holdout或真实未来窗口。

## 范围边界

内核输入头的后64B存放两个身份字段，但**内核及原reference不验证这64B的语义或摘要正确性**。本次完整adapter、tensor和record身份由host验证；不能写成HIA内核完成了SHA承诺验证。

该结果也不证明任意模型全局原子事务、并发可变内存安全、在线publisher/journal、生产准入或任意checkpoint布局。测试的输入输出是隔离独立buffer，源文件保持只读。这里完成的是预先固定的一个真实失败候选的字级重放与恢复。

原HIA资格源码及边界见固定提交 [1f2cbd06cb4cd49be79d98b8694bdb0c0289ad7f](https://github.com/TrillionniumFoundation/hepta-runtime/tree/1f2cbd06cb4cd49be79d98b8694bdb0c0289ad7f/experiments/weight/hia_f32_literal_scatter_qualification_20261220_4e1f)。本次root release、实际终态、原始输入输出和原资格完整包均进入私有归档；公开目录只包含代码、身份、聚合回执和本报告。

## 最小复核入口

完整私包解开后，执行 `python3 delivery/verify_saved_native_event.py --prepared prepared --event actual_event`，即可只用标准库复核保存字节，不加载内核。原owner/worker及冻结协议同时保留用于审阅，已完成事件不应以同目录或同event key再次运行。

完整归档包含实际kernel、source/candidate、正反向packet、原生完整输出、原owner/worker结果、全SHA清单、最终prelaunch及原27例归档。关键ABI依赖仅以路径/大小/SHA固定；它们不等于完整操作系统镜像闭包，也不承诺另一环境无需重新资格即可执行。
