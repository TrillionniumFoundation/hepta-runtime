# Qwen 固定八单元回答的独立 CPU 评分准备

## 当前状态

此目录是 prepared-only。原 8 个模型单元已经在生成前冻结；本评分程序不启动模型、不训练、不重新抽题、不改变 token cap，也不重新运行原 24 个 grader 资格例。当前尚未生成最终 8 单元证据索引，尚无本次真实回答评分或新的执行授权。

原作者提交固定为 4d09ba6d6a7e891dd8063974dfe81b3d78e3494f。继续使用已通过 24 项人工例的原 mathqa/evaluate 中 18 个精确 AST 节点；节点正文和装饰器均无改写。原安装与资格包已逐字恢复，106 个私有 target 文件完整匹配，当前 Python 与已有 SymPy/mpmath 的 1675 个身份文件共 42642713 字节也在纯 I/O 核验中匹配。这里的恢复和哈希不是新安装或新 grader 性能实验。

## 固定数据和分母

题目固定为 956、673、1242、721、1177、235、457、635；四臂为 base、published_edit、layer15_only、layer19_only。每臂原两个 batch、每 batch 四题，seed 分别为 0/1；共 8 个 cell、32 个计划回答。Gold 只在 CPU grader 的私有输入中，始终不进入模型 source/protocol。

最终 evidence index 必须保留全部八个原 ordinal，且每个都明确四个 slot；未运行、未返回、失败、未知均须留下来源回执和具体 missing reason。响应只接受原冻结 worker 完整写出的 *_BATCH_*_ROW_*.json，不从中断 token stream 构造答案，不追加生成、不重解码生成前缀当作完整返回。每行核对原 protocol SHA、arm、batch、seed、题索引、题干 SHA、保存 manifest 中的完整文件 SHA、token 数 1..32768、原 finish_reason。

主比较仅纳入 owner COMPLETE_ONE_FIXED_CELL 且子进程 exit0、生成完成、完整模型恢复通过、收集完整、3570 秒最终门通过，并且 worker 完成四条回答的 cell。任一主比较合格 cell 缺少一条保存回答会拒绝评分事件，而不静默降低其分母。失败 cell 内若确有原 worker 已完整保存的回答，可以使用同一评分器计算，但只进入单独的描述统计。

每臂始终报告 planned_n=8、available_n、missing_or_unqualified_n、正确数；available_n=0 时准确率为 null。固定输出全部六个两两比较，只在相同题索引的已合格回答交集上报告胜/平/负和实际配对数。缺失不是错误，也不是成功；不以较小可用子集的准确率冒充完整八题准确率。不进行显著性检验或全基准外推。

## 原评分语义与隔离

主指标直接调用原作者 extract 和 is_correct：保留最后 boxed/fbox 的处理、think 块截断、math-verify 的 exact 原语义。lenient_correct 仅为原作者规定的副指标，不能取代主分数。原代码自行把数学解析/验证异常处理为 false 的情况仍保持该原行为；本层额外异常则记录 GRADING_ERROR_UNSCORED，并使整事件失败，不能重试该行改变结论。

依赖为 math-verify0.9.0、latex2sympy2_extended1.11.0、antlr4-python3-runtime4.13.2；私有 target 仅按原方法追加 sys.path。已有 SymPy1.14.0、mpmath1.3.0 不被替换。代码使用 Python -I -B，不能把 PYTHONHASHSEED 在 -I 下视为固定。运行前后核源、输入、Python/stdlib/已有依赖/私有 target，记录实际已加载文件身份，并拒绝 Torch/JAX 导入或 GPU 文件描述符。

作者的主线程 5 秒解析/验证 alarm 不改。grader 独立进程内没有包围整个任务的 signal.alarm；其上层 owner 用独立进程 wait(timeout) 约束总墙钟，避免作者 alarm 覆盖模型 owner。主/副 predicate 各最多调用一次每个可用回答；底层 parser/verify 的实际调用数不侵入原体统计，明确为未观察，原有 cache 保留。

## 资源和失败处理

拟定组合 CPU 接受上限 600 秒，worker 自身 CPU soft/hard570/571秒，owner wall900秒、child wait840秒、完整 outer930秒。地址空间和验收峰值 RSS 均1GiB；单文件4MiB、目录16MiB、两个日志合计8MiB、已加载身份哈希总量128MiB、启动空闲512MiB。所有限制只降低；继承限制小于本协议最低需求时，在任何评分启动前拒绝，不能提高既有限制。该预算是有限上限，不保证极端符号表达式一定成功。超限保留首个失败，不放宽、重新评分或截断输出伪装完成。

单一 outer→owner→worker，使用 create-only claim/output 与源输入 SHA。owner/worker 之间绑定同一最终 protocol SHA；worker 前后再核全部冻结输入。owner 记录完整 child reap 后成本，outer 记录完整 owner 及等待后代 CPU 与 launch→exit wall；这些重叠成本不能相加。最后 JSON 序列化的取样边界如实注明。超时终止 owner 时，其既有 parent-death guard 会终止 worker；硬杀导致终态缺失仍记未知，不宣称保证最终收集。

## 实际做过的准备检查

新九项合成元数据检查已执行一次并全部通过：完整四行、合格 cell 缺行拒绝、失败 cell 的两条完整返回与两条缺失、题干身份改变拒绝、seed 改变拒绝、manifest 无该行拒绝、零 token 拒绝、固定分母/配对交集、重复评分 slot 拒绝。未调用任何原数学 predicate、未导入科学包、未重复24例；CPU约0.00570秒。之后新增 outer 仅做 AST/静态绑定检查，不声称其执行资格已经完成。

这些检查只验证证据与汇总控制流，不等同真实回答成绩。实际执行前仍必须：从原 provider 三个 artifact 保留每个 cell 的 source/response/worker/owner 原件及文件哈希；冻结最终八单元证据索引与追加输入 manifest；根 agent 审阅 ready draft、签署单次 release；保存完整 final prelaunch 到 Library 后才启动一次。

## 当前待补字段

PROTOCOL_PREPARED.json 的 evidence_index_pin 为空，status=PREPARED_ONLY，不能执行。最终 ready draft 仅可增加已存在原件的证据索引/输入 pins 和按既定流程的 root release/draft pins，不能改题、臂、评分语义、预算或已审源码。所有阴性与缺失结果保留。任何完整成功只指这个 FP32/HF、八题、每臂一采样的端到端端口，不是作者 BF16/vLLM、每题两采样和全 GSM8K/MATH 测试的数值复现。
