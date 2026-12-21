# Qwen 公开权重编辑：R2 与独立 R3 四臂质量结果

## 主要结果与证据完整性

**独立 R3 的八道固定题、四个固定臂均产生了可认证的完整回答，原作者主评分为 base 1/8、两层编辑 3/8、仅第 15 层 3/8、仅第 19 层 4/8。三项事前固定的配对比较经 Holm 调整后分别为 1、1、0.75，没有显著性结论。** 本报告没有重新评分、生成、解码或选题。

两项限制同时成立。第一，R3 八个生成单元均在四个完整 ROW 保存之后触发 `OBSERVED_GPU_MEMORY_CAP`，原 child exit=1、科学单元状态失败；后续环境资格、缓存、参数恢复和进程回收通过，并不把显存门改成通过。第二，唯一评分已经完成，但评分后打包进程 exit=137，随后临时工作区被清空，**完整 R3 RESULT 与逐题评分 journals 未能保全**。当前保存的是原工具观察到的全部 32 个主评分布尔、四臂聚合结果与原统计，以及按原 SHA 恢复的 OWNER、OUTER、事后描述结果及源码。它们不是完整 RESULT 的替代原件，也不是补造的 journal；没有重评分来填补缺失。打包进程被杀的具体原因未获证实。

R3 原八格生成证据、完整答案文件、控制/释放证据和评分预启动包均已保存。原 RESULT 的已观测身份为 100,879 B、SHA256 `3776db686bd9fe446c3b4fa36a7594d94314498de05affdc21ca63f7b335ccc1`；工具观察投影为 2,720 B、`cbb119b14b52d8d12fc1c552119ad5186b199eb3a32b4084d8dee5db6ef2e0f4`。R2 的完整评分结果、journals、源码、输入、预启动包和 claims 已在重连前保存。两研究的保全状态不同。

## 1. 固定问题与比较范围

对象是作者公开的 Qwen/Qwen3.5-0.8B 两个矩阵编辑；本研究复用已给定编辑，不宣称重新发现它们。四臂为 base、published_edit（两层）、layer15_only、layer19_only。固定题号顺序为 `[956,673,1242,721]` 与 `[1177,235,457,635]`，两个 batch 各四题，seed 分别为 0、1，每题每臂一次样本。实验单位是八道题；32 是四臂答案槽数，不是 32 道独立题。

两研究保持 FP32、HuggingFace eager、thinking=true、temperature=0.6、top_p=0.95、top_k=20，以及仅作用于已生成历史的 presence penalty=1.5。R2 上限 32,768 token；R3 是 R2 暴露控制/墙钟问题后另行冻结的 8,192-token 研究。R3 不声称在全部历史信息出现前预注册，不将 R2 前缀补成新回答；两研究不合并分母、正确数或成本。

这是小型、有限预算、FP32/HF 的部分复现，不是作者 BF16/vLLM、32,768-token、每题两个样本及完整 benchmark 的准确率重现。本次没有同预算训练的新对照；基础模型训练、作者搜索和本次固定编辑应用成本分开。

## 2. R2：4 个回答可评分，28 个位置未知

唯一 R2 评分实际完成 extract/primary/lenient 各四次，仅 c07 的四个完整原始 ROW 满足认证合同。主评分三对一错；其余 28 个计划位置未知，未对 token 前缀解码或评分。

|R2 臂|认证回答|主评分正确|错误|未知|固定八题识别区间|
|---|---:|---:|---:|---:|---|
|base|0|0|0|8|[0,1]|
|两层编辑|0|0|0|8|[0,1]|
|仅第 15 层|0|0|0|8|[0,1]|
|仅第 19 层|4|3|1|4|[3/8,7/8]|

识别区间表示未知二元结果的可行范围，不是抽样置信区间。仅第 19 层已完成子集的 3/4 只能作副指标。三个 base 配对家族不完整，原统计为 `NOT_COMPUTED_INCOMPLETE_FIXED_FAMILY`，没有只选完整配对做检验。

原 c00 曾派发，正式 run 返回非终态后控制器触发取消，没有可认证的完整科学回答。评分索引的 `DISPATCHED_UNRESOLVED` 表示质量证据不能进入评分，不是撤销已有取消回执。c02/c04/c06 未派发；四个 b1 单元保留原失败终态，仅 c07 四个完整回答按事前规则可评分。控制中断、科学超时、未派发和答错没有混成一种失败。

## 3. R3：固定八题结果与原统计

R3 全部 32 个 ROW 在唯一评分时通过身份、来源、token/finish 元数据和完整性合同。正常返回的 `finish_reason=length` 是有限 token 上限下的完整生成，可以评分；墙钟中断和未认证前缀保持未知。按事前规则，完整 ROW 可在整格后续资源门失败时进入评分，整格失败状态不改变。

|R3 臂|主评分正确/8|错误|未知|lenient 副评分正确/8|stop|length|
|---|---:|---:|---:|---:|---:|---:|
|base|1/8|7|0|5/8|1|7|
|两层编辑|3/8|5|0|6/8|3|5|
|仅第 15 层|3/8|5|0|4/8|3|5|
|仅第 19 层|4/8|4|0|5/8|4|4|

主评分与 lenient 使用既有不同谓词，后者始终为副指标，不能按数值高低切换主终点。已保全逐题主评分如下；逐题 lenient 和解析后的 prediction 未被重建。

|题号|base|两层编辑|第 15 层|第 19 层|
|---:|---:|---:|---:|---:|
|956|0|0|0|0|
|673|1|1|1|1|
|1242|0|1|1|0|
|721|0|0|0|0|
|1177|0|0|0|1|
|235|0|0|1|1|
|457|0|1|0|1|
|635|0|0|0|0|

|预定对照|胜/负/平|平均主评分差|双侧 exact p|Holm p|
|---|---|---|---:|---:|
|两层编辑 − base|2/0/6|2/8|1/2|1|
|第 15 层 − base|2/0/6|2/8|1/2|1|
|第 19 层 − base|3/0/5|3/8|1/4|3/4|

以上复制原已计算的固定统计，没有再次运行统计脚本。检验解释依赖 discordant 配对符号交换性；共用 seed 本身不证明该假设。样本很小，没有显著性。逐题描述性交互 `both − layer15 − layer19 + base` 平均为 −3/8；它不是新神经机制或普遍负协同的因果证明。

## 4. 工程失败与串行释放

R3 每格 generation 返回并保存四个完整 ROW 后，观察到的 GPU memory peak 超过冻结门。八个 owner 均为 `FAILED_OR_INCOMPLETE_NO_RETRY`，child exit=1、scientific complete=false。参数恢复、完整 cache-after、child 回收及 process group 静止的证据通过，因此原规则允许继续预定臂。`qualification_eligible=true` 不表示显存门通过或完整科学成功。

两个 batch 使用两个分别登记的 runtime 串行执行，最多同时拥有一个。第一批正式 release 确认后才创建第二批，第二批结束也有正式 release。原 manager 的 `phase=released` 由 endpoint-absence reconciliation 产生；本地保留正式响应及固定实现，没有单独声称保存其内部 assignments 列表，也不以本地退出推断云端停止。

## 5. POSTHOC：finish reason 与已保存评分

root 在原评分完成后，只对保存 journal 的 arm、finish_reason、主/副正确布尔做了一次事后汇总。没有读取原回答文本、重新解码/评分或新做显著性检验。

|结束方式|回答数|主评分正确|lenient 正确|
|---|---:|---:|---:|
|stop|11|11|11|
|length|21|0|9|

这是一项样本内关联：严格主评分与是否形成终止回答有关。它不证明编辑通过某个因果中介改善推理，也不证明缩短生成必然提高准确率。主终点、八题分母和三项对照不变。事后汇总及源码按先前 SHA 恢复；其底层完整评分 journal 后来缺失，本次没有重跑汇总。

## 6. 实际调用与有限成本

R3 八格 generation_started/completed=8、模型构造与反序列化各 8、batch-forward_started/completed=65,536、生成 token slots=262,144。首个 batch-forward 含 prefill；token slots 含已结束行 padding，不能说成去 padding 后的真实内容 token 数。新梯度、optimizer step 和自动重试均为零。

公开输入 HTTP 启动/完成各 12、redirect 10，实际 body 3,520,331,144 B。真正改变/恢复的 tensor 操作各八次；每格完整恢复证据另复制两个 tensor，共十六份，不能混称十六次编辑。

|成本范围|CPU 秒|wall 秒|限定|
|---|---:|---:|---|
|R3 八格 owner 自身截至 collection 合计|141.387936507000001|不相加|尾部序列化/stream tail 未覆盖|
|对应已回收 child 树互异 CPU 合计|5341.3286029999997|不相加|generation CPU 已含在内|
|上两项云端已知部分 CPU|5482.716539506999701|不相加|不是完整 provider CPU|
|独立主机 controller＋CLI 树|261.935976137|6290.552464379929|与云端为不同主机；wall 不可加|
|跨上述互异树的已知部分 CPU|5744.652515643999701|不定义|不是完整研究算力或 GPU 账单|
|R2 唯一 CPU grader outer|4.213238997|4.316820492000261|包含 owner/回收后代，不含 outer 最后 JSON 序列化|
|R3 唯一 CPU grader outer|6.121121454|6.145784686996194|同一范围，不再加嵌套 worker/owner 样本|

历史失败、传输、安装、作者搜索及基础模型训练成本没有被这个有限小计补齐。provider 全部 CPU、计费 GPU 小时和完整研究总 CPU 均为 null。原 owner cost_scope 关于 provider 完整外层成本的宽泛句子仅作为原文保留，以这里已核范围为准。I/O 归档成本另记，不混入科学 CPU。

## 7. 源码、评分身份与复用边界

评分复用作者 commit `4d09ba6d6a7e891dd8063974dfe81b3d78e3494f` 的 18 个原 AST 节点，函数正文、装饰器和顺序固定。依赖为 math-verify 0.9.0、latex2sympy2_extended 1.11.0、antlr4-python3-runtime 4.13.2、Sympy 1.14.0、mpmath 1.3.0。gold 未进入 GPU payload。R2/R3 顶层 extract、primary、lenient 调用各为 4/32；内部嵌套 verify 次数未插桩，不能当作同一计数。

公共目录提供每研究九份逐字原评分源及全部十份的 SHA 身份。包含真实账号绑定的 `formal_evidence.py` 保留在完整私有预启动包中，因此公共集合不是可直接运行的私有证据认证工具。`source/r3/score_saved_cells_r2.py` 的历史文件名不改，实际研究身份由冻结协议给定。只有 token-cap adapter 与研究/账号绑定模块有差异，原评分谓词和固定统计模块未为结果修改。

事后汇总源码的本机路径被换成必填参数，是明确标记的机械可移植修订，未再次运行。原 SHA 和改动范围见 `posthoc/SOURCE_PROJECTION.json`。公共文件不含回答文本、gold 内容、provider 账号、本机绝对路径或私有 Library locator。完整私有包另有授权索引，公共包引用仅给文件名、字节数、SHA 和版本。

### 固定来源

- [作者 exp8_math 固定 commit](https://github.com/RikiyaT/lm_understand-logs/tree/4d09ba6d6a7e891dd8063974dfe81b3d78e3494f/exp8_math)。
- [GSM8K 官方 test.jsonl 固定 commit](https://github.com/openai/grade-school-math/blob/3101c7d5072418e28b9008a6636bde82a006892c/grade_school_math/data/test.jsonl)：749,738 B，SHA256 `3730d312f6e3440559ace48831e51066acaca737f6eabec99bccb9e4b3c39d14`。
- base：Qwen/Qwen3.5-0.8B，commit `2fc06364715b967f1860aea9cf38778875588b17`；原 safetensors 1,746,942,600 B，SHA256 `04b1c301231dd422b8860db31311ab2721511346a32cb1e079c4c4e5f1fe4696`。
- 本目录结果、成本、保全状态、源码身份和包引用记录原件 hash。所有恢复只复制/核验既存原件，没有以重跑把缺失档案变成完整。
