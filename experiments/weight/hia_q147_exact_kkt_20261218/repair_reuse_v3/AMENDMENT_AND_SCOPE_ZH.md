# KKT v3：导出修正与保留输入复用

v2 的真实失败保持原样：1 次 assembly、1 次 emission、0 link、0 native；54 个 synthetic oracle 及 59 个 wire 的预冻结已经完成。其完整 152-member 包已存 Library，SHA dcc4dd80e13abea63c6360b7bf535aac64a7aec4575e3432a5472682a402ba97。失败来自 emitter 自动将 scalar-only helper kkt_finite_word_gt 列入可公开函数，导致单 borrowed-entrypoint 断言失败。

## 唯一 kernel 修改

MINIMAL_NATIVE_SOURCE_DIFF.patch 只给该 comparator 增加一个不读取、不写入的 readbuf context 参数，并在两个已有调用处传入原 g。比较、±0、严格/弱 tie、所有数学、位宽、fixtures 和 52 文件 compiler 均未改。此模式与已资格 argmax 的 finite_word_gt 内部 helper 相同。不能改用 exports(...)：原 borrowed-byte ABI 明确拒绝 nominal/scalar export contract。新 source 只重新生成符号文本，尚未 assemble/emit/link/native。

完整证明和 ABI 沿用 v2/MATH_AND_ABI_ZH.md；本补充只改变 helper 的导出资格，不改变任何参数、RHS、乘子、输入字节或 proof acceptance predicate。

## 不重复 Python oracle 或真实编码

新 reuse_frozen.py 仅读取 v2 原 protocol、失败 RESULT/supervisor、EMISSION、INPUTS_FROZEN、NORMALIZATION_BINDING 和全部 59 wire 的精确 SHA；先检查旧 protocol/encoder source pins、完整五原输入、D/候选身份、54 oracle 决定与其固定期待一致、五真实 wire 同 prefix 及四 batch 完整不相交覆盖3423。

这些是已保存身份与结构字段核验，0 新 host oracle、0 新 fixture construction、0 真实 Fraction row/stationarity/RN32/Gram/objective 计算、0 真实 wire 编码。原59个输入 bytes 顺序和预声明期待不变。全部输入在 v3 assembly 前再次按SHA固定；真正的59次 native 仍是首次执行。

v2 的 original protocol SHA 始终保留在 retained 文件里；新 INPUTS_FROZEN 只记 v3 调用来源并明确链接旧 freeze，绝不把旧回执的 protocol 字段改成 v3。

## 历史与预算

本修订拟新增最多 1 assembly、1 emission、1 compile-wrapper、1 ld identity query、1 link、59 native。KKT 任务历史累计上限：assembly2、emission2、link1、native59、synthetic oracle54。每个 native 数学分量与 v2 计划相同；原零次 native 失败不会冒充“已通过59”。

资源保持每进程 child CPU120 s、parent CPU10 s（Popen后才降低）、AS512 MiB、FSIZE32 MiB、单CPU0、total wall180 s、kill收尾5 s、outer195 s、free>=64 MiB。原6.792745313 s失败与原CPU成本单列，不宣称整个任务仅一次编译或只消耗一次预算。

只创建新的 v3 专属 source/protocol/execution root。任何失败或 unknown 继续保留原身份，不自动另起、加预算或改数据。原 D planning=false，模型质量/生产 gate=false，0 optimizer/Actor/DP/weight edits。

