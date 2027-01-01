# HIA 原生 C=1 矩可行性候选

本包把已独审的条件矩可行域证明落实为一个新的 HIA Core 生成器及一次性验证 worker。当前只有源码和预声明输入，尚未执行生成器、HIA verifier、编译器或 native；SOURCE_FREEZE.json 是源码原字冻结，不是编译或科学通过记录。

实现固定两状态的 2×6 F32 矩头，使用整数 bit decode、有效数精确48位平方和向上舍入。非零极小 d 的平方向上界是最小正次正规，负零按接口规范化。2d 从实际序列化 d 生成。guard 与被拒绝的 project 不写稳定 target；合格 project 从scratch一次完整复制候选；restore在同一地址逐字复制父48B，包括父符号零。

阅读顺序：PROOF_ZH.md → PROTOCOL.json → source/generate_core.py → PRESPECIFIED_FIXTURES.json → source/run_native_once.py。ISA_SOURCE_EVIDENCE.json 保存实际只读源码证据；theory/保留先前两篇证明与独审原字。父 Q29 Builder 原字保存在 parent_sources/，复用范围见 PARENT_SOURCE_PROVENANCE.json。

预定未来实验有18个样例，每个guard/project/guard/restore/guard，以及预算0、陈旧父版本和ABI边界检查，共101次调用；全部使用预声明的合成原字。成功要求53次独立精确候选证书、106个坐标检查、同一target地址与原字/guard报告恢复。没有神经head dot、NDU调用、市场标签或新样本。

下一阶段仍需：独立源码/fixture审阅；明确准备授权后生成Core并检查其派生来源；无ELF加载构建；新的环境和最终源码/ELF独审；root唯一一次派发。执行资源优先正常HeptaRuntime Colab CPU，库作为精确输入。所有模板全部默认false，不能作为可消费授权。任何失败保留原态，不自动重试。

本包没有修改旧Q29 bank、其成功归档、任何真实checkpoint或12个任务质量门。新组件的机械通过也不能直接推导真实任务值改善，生产采纳始终0。

## r2 增量

见 R2_CHANGELOG_ZH.md。新增纯生成有界入口；准备期限从 main 入口计，目标ELF加载尝试/完成单列，freeze清单自身前后核验。原数学、Core生成逻辑与101调用fixture保持原字。此版源码冻结与未来真实运行资格分开，读取回执会明确Git与工作区物化状态。
