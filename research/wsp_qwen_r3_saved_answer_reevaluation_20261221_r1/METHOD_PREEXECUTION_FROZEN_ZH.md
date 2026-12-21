# R3 保存答案的一次独立重复评分验证：REEVALUATION，准备稿

## 1. 目的和原事件边界

本事件只补足已完成 R3 保存答案评分的可复查记录。原始 R3 评分实际完成且工具输出观察到 32 项主评分、四臂主评分及宽松评分汇总；其完整 `RESULT.json` 和逐题 journals 随后在本地保全过程及环境重置后丢失。原 `RESULT.json` 的已观察身份为 100879 B，SHA256 `3776db686bd9fe446c3b4fa36a7594d94314498de05affdc21ca63f7b335ccc1`。已保存的 2720 B 工具观察投影不是该完整原件。

原事件 `wsp-qwen-r3-8192-fixed8-original-grader-4e1f-20261221-v1`、原 claim、原终态、原成本及原缺失记录均保留。新事件键为 `wsp-qwen-r3-8192-saved-answer-reevaluation-4e1f-20261221-v1`；新 claim 名称含 `saved_answers_REEVALUATION`，全部新评分、owner 和外层结果在本准备根的 `REEVALUATION` 子目录中产生。新日志的文件名可以沿用原程序的 `PRIMARY_RETURNED.jsonl`、`SCORES_RETURNED.jsonl`、`RESULT.json`，但它们属于这次重复验证，不能改名或描述成已丢失原件的恢复。

这是同一组已曝光答案、同一评分程序的一次重复验证，不是独立新样本，也不是额外模型质量实验。额外评分及成本单独入账。无论一致、差异、资源失败或缺失，均保留第一次新返回，不再次评分。

## 2. 固定输入及恢复方法

从原 R3 release-inclusive Library 预包恢复 299 个原文件，共 79496233 B。原 ZIP 为 `Hepta_Qwen_R3_8192_Grader_Released_20261221_R1.private.zip`，72859276 B，SHA256 `238fcd1cc355cb0f01300b3e68fb1115d762356355c8890241a345a0421f5dc8`。恢复以 1 MiB 流核完整 ZIP、原逐成员清单、CRC、前后身份及写后 SHA，所有原件落在新准备根 `original_snapshot/files/`，源包保持不变。

所有正式终态、五个正式 artifact、原完整 ROW、gold、generation COMMON、各 cell 的 launcher/protocol、绑定和提交回执原字节不变。输入定位索引只替换本地路径；逆向路径替换必须逐 JSON 恢复原索引，bytes/SHA 全不变。不会调用 `inspect_all`、原评分 main 或作者函数来准备材料，也不在准备阶段解析 ROW 或 gold 答案。

八题顺序固定为 956、673、1242、721、1177、235、457、635。四臂顺序固定为 base、published_edit、layer15_only、layer19_only；32 是四臂乘八题的槽数，不是 32 个独立题。原所有八格在完整 ROW 后发生的 GPU_MEMORY_CAP 工程失败、原 status、恢复/回收/缓存结果均保持；完整已认证 ROW 仍按原预声明规则评分，不新增“整格成功”或 restoration 筛选门。

## 3. 原算法逐字复用

原十个评分文件全部逐字复制，包括 evidence adapter、formal evidence、fixed summary、exact author loader、worker、owner、outer 和支持源。作者仓库固定提交 `4d09ba6d6a7e891dd8063974dfe81b3d78e3494f`；选择的 18 个原 AST 节点连同装饰器、顺序、源码段与整文件身份均静态复核，不执行作者代码。原五秒 timeout 语义和原谓词不改。

五个依赖固定为 math-verify 0.9.0、latex2sympy2_extended 1.11.0、antlr4-python3-runtime 4.13.2、Sympy 1.14.0、mpmath 1.3.0。原私有 target 的 106 个文件只搬迁路径；原解释器、十项 stdlib 来源与 1664 个现有依赖文件组成的 1675 项 runtime 身份保持。准备仅进行这些文件的字节校验和一次 stdlib-only 解释器版本/flags 观察，不导入数学依赖，不安装。未来执行中仍由原 worker 完整复核实际来源、版本、加载映像和前后输入。

原 24 个人工 fixture 的已完成回执作为原输入保留。本事件不再运行 fixture；不会以重复人工资格替代这次真实保存答案重复验证。

## 4. 唯一新增包装层

只新增 `reevaluate_saved_answers_once.py`。它在同一子进程中调用原 `score_saved_cells_r2.main()` 一次，不能重试。原 owner 和 outer 的源字节保持不变，`worker_pin` 改指新包装层；原 worker 的精确 pin 另外绑定。包装层预先核新事件/claim/输出命名空间与原观察投影，随后运行原程序；观察到的预期布尔值不会作为原评分算法或 gold 的参数传入。

原 worker 对每个已认证完整 ROW 先做原 extract 和 primary，立即 fsync `PRIMARY_RETURNED.jsonl`，再运行 lenient，最后 fsync `SCORES_RETURNED.jsonl`。资源异常传播和宽松评分异常处理完全沿用原源。资源或身份拒绝终止本次调用；普通主评分或宽松评分异常按原控制流保存逐行记录并继续其余固定行，最终整次失败。不对失败行重试，不换答案、不重提取、不改变超时。

原 worker 返回后，新包装层只读取新 `RESULT.json` 内已经保存的布尔值和整数汇总。它不调用任何作者函数，也不对 tokens 做 decode。新 `REEVALUATION_COMPARISON.json` 绑定新 RESULT 与 journals 的 SHA，并保存所有逐项比较、失败和成本采样。即使比较不一致，新 RESULT 和 journals 仍保留，包装层返回非零，原 owner 记录 `FAILED_NO_RETRY`。

## 5. 事前期望和一致性规则

完整绑定原工具观察投影，2720 B，SHA256 `cbb119b14b52d8d12fc1c552119ad5186b199eb3a32b4084d8dee5db6ef2e0f4`。其主评分向量按上述八题顺序为：

| 臂 | 原 primary 布尔向量（0/1） | primary correct | lenient correct |
|---|---|---:|---:|
| base | 0,1,0,0,0,0,0,0 | 1/8 | 5/8 |
| published_edit | 0,1,1,0,0,0,1,0 | 3/8 | 6/8 |
| layer15_only | 0,1,1,0,0,1,0,0 | 3/8 | 4/8 |
| layer19_only | 0,1,0,0,1,1,1,0 | 4/8 | 5/8 |

通过要求是 32 个主评分布尔值逐项一致、四臂 primary correct 汇总一致、四臂 lenient correct 汇总一致；此外新程序须完整返回 32 次 extract、32 次 primary、32 次 lenient，且原身份/工程终门通过。原逐题 lenient、prediction、boxes 和 journal 字节没有完整留存，因此不能宣称这些项目逐项复现。新事件会保存它们的新结果，但它们是新增重复验证记录。

原固定八题分母、三组 base 配对、Holm 家族和描述性交互由逐字复用的 `fixed_summary.py` 原样生成。它们是同一答案的重复汇总，不作为新增样本叠加，也不另选有利结局。比较程序不再增加显著性检验。

## 6. 一次性边界、资源和记账

保持原 CPU 评分预算：worker CPU 570 s，owner/outer 合计 CPU 接受门 600 s，child wall 840 s，owner wall 900 s，outer wall 930 s；地址空间及 RSS 各 1 GiB；单文件 16 MiB，评分目录 64 MiB，两目录 80 MiB，日志 8 MiB，启动空闲至少 512 MiB；原输入总量、文件数和 prelaunch 上限不变。每个预算是新事件上限，原事件成本不会被替换。

最多一次原 worker 调用和各 32 次顶层 extract/primary/lenient。原谓词内部 verify 调用没有独立插桩，仍记 unknown/null，不能把顶层 32 当内部 verify 总数。模型、生成、tokenizer decode、训练、优化器、fixture 重跑和网络均为零。

原 owner 统计完整子进程回收和前后身份检查，原 outer 统计完整 owner 及子进程寿命。包装层和原 worker 的局部 CPU/wall 属于嵌套采样，不与 outer 合计再次相加；outer 最后自身 JSON 序列化仍按原声明留在采样边界之外。所有新成本另列“保存答案重复评分验证”，不并作新增 GPU 生成成本。

## 7. 执行与保存的前置条件

当前只准备。新的 root 必须审阅完整源、元数据路径 diff、观察期望、资源和所有 pins，再写独立 release。仅允许把 prepared protocol 的 status、root_release_pin、draft_pin 三字段机械冻结。包含 release 的完整新预包必须先保存 Library，核原文件 SHA、Library id/version xattrs，随后才允许原 outer 一次启动。

新 claim、终态和两个输出目录必须不存在。原 claim/终态持续只读核对，绝不删除、重置、覆盖或搬到新事件。完成后先将新小 RESULT、journals、比较与 owner/outer 回执分别保存，再使用有界 1 MiB 流式归档；未知写入先核原件而不重新评分。即使完全一致，报告也必须继续披露原完整 RESULT/journals 曾缺失，以及此次是另行授权并计成本的 REEVALUATION。
