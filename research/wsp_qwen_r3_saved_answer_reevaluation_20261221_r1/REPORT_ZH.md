# R3 保存答案重复评分验证：REEVALUATION 完成报告

## 结论与记录完整性

这次独立、事前绑定期望的一次性重复评分已完成，终态为 **REEVALUATION_MATCH**。同一组 32 个已保存完整答案的主评分布尔值逐项一致，四臂主评分与宽松评分汇总也全部一致。新事件没有模型、生成、tokenizer decode、训练或 fixture 重跑。[公开结果投影](REEVALUATION_PUBLIC_SUMMARY.json)保留全部 32 个预期/实际主评分布尔值和四臂比较。

**原评分的完整 RESULT 与 journals 仍然缺失。** 本次新产生的 RESULT、PRIMARY_RETURNED、SCORES_RETURNED 是另行授权、另行计成本的 **REEVALUATION 新记录**，不能称作原件恢复。原缺失 RESULT 的已观察身份为 100879 B、SHA256 `3776db686bd9fe446c3b4fa36a7594d94314498de05affdc21ca63f7b335ccc1`；新 RESULT 为 104694 B、SHA256 `3e98c86e8eea4f04bd1a31da6fd709e210f56ef35fabb31232d871b934fcf7e5`，两者不是同一事件或同一字节对象。

原事件和透明部分保全说明位于不可变提交 [9c88d311fd32822c5cc7421de9d46448ff97cf69](https://github.com/TrillionniumFoundation/hepta-runtime/tree/9c88d311fd32822c5cc7421de9d46448ff97cf69/research/wsp_qwen_r2_r3_quality_actual_20261221_r1)。该历史报告、原 claim、原终态和原缺失说明不修改。本目录只追加这次新验证及其单独账本。

## 1. 固定对象与预声明规则

新事件键为 `wsp-qwen-r3-8192-saved-answer-reevaluation-4e1f-20261221-v1`。八题索引仍为 956、673、1242、721、1177、235、457、635；四臂仍为 base、published_edit、layer15_only、layer19_only。32 是四臂乘八题的答案槽，独立题数仍为八。本次重复评分不增加任何新质量样本，不能把前后两次评分合并成 64 个样本。

原生成 R3 的八格均在完整 ROW 写出后触发 OBSERVED_GPU_MEMORY_CAP。它们的科学资源失败、child exit1、原状态、缓存/恢复/回收证据全部保留。本次沿用原已冻结的“认证完整 ROW 可评分、整格状态另列”规则，不放宽显存上限，也不把资源失败改为模型运行成功。

原十个评分源文件，包括原 worker、owner、outer，全保持字节相同。作者源固定提交 `4d09ba6d6a7e891dd8063974dfe81b3d78e3494f` 的 18 个选择 AST 节点、装饰器、节点顺序、原五秒谓词 timeout 和五个依赖版本均不变。唯一新增的包装层只调用原 worker 一次，返回后读新 RESULT 的已保存布尔/整数元字段进行比较，不向原评分算法传递预期结果，不改变 gold 或文本。

完整原 299 文件、正式八格证据、源、gold、106 个私有依赖文件及 1675 项原 runtime 文件身份均事前核验。输入索引只机械搬迁本地路径，逆向映射恢复原索引；原证据内容 SHA 不变。新 release、正式协议和完整预包在执行之前已保存。

## 2. 实际结果

| 臂 | 本次 primary correct | 原观察 primary correct | 本次 lenient correct | 原观察 lenient correct | 正常达到 8192 上限的 length 答案 |
|---|---:|---:|---:|---:|---:|
| base | 1/8 | 1/8 | 5/8 | 5/8 | 7/8 |
| published_edit | 3/8 | 3/8 | 6/8 | 6/8 | 5/8 |
| layer15_only | 3/8 | 3/8 | 4/8 | 4/8 | 5/8 |
| layer19_only | 4/8 | 4/8 | 5/8 | 5/8 | 4/8 |

32 个主评分逐项一致，不只是总数一致。四臂 primary 与 lenient 汇总的 8 项比较全部一致；没有主评分、宽松评分或比较错误。原逐题 lenient、提取 prediction、boxes 及 journal 字节没有完整留存，因此本次不宣称这些项目与原事件逐项相同。新 journals 完整保存了它们在本次验证中的返回。

原 fixed-summary 源在本次评分中照常生成相同的三个 base 对照：published_edit 为 2 胜/0 负/6 平，layer15_only 为 2/0/6，layer19_only 为 3/0/5；原精确检验的 Holm 值仍为 1、1、3/4。描述性交互均值仍为 −3/8。它们是对同一组固定答案的重复汇总，不是新的显著性证据，也不能证明编辑普遍有效。

## 3. 调用和额外成本

本次只派发一次 outer、一次 owner、一次原评分 worker。实际新增顶层调用为 extract 32、primary 32、lenient 32，各 32 次均返回；model、generation、tokenizer decode、fixture、安装、网络调用均为 0。原谓词内部 verify 未插桩，内部调用总数仍记 null，不能从顶层 32 次推成内部总数。

| 新事件的非重复成本范围 | 原回执数值 |
|---|---:|
| 完整被回收 owner 及其后代 CPU | 8.307108999999999 s |
| outer 自身 CPU，至最终回执准备阶段 | 0.032355456000000005 s |
| 上两项合计的已知 CPU | 8.339464455999998 s |
| outer 报告的 owner 启动至退出与收集检查区间 wall | 8.395341586998256 s |
| 后代峰值 RSS | 96,735,232 B |

原 worker、包装层和 owner 的内部采样包含在上述外层计量中，不能再次相加。该合计覆盖完整被等待的 owner 及后代，outer 最后自身 JSON 序列化、前置准备、Library 上传/打包 I/O 和未观察的平台开销不在该 CPU 数字中；它不是整项研究的总算力或 GPU 账单。原评分事件成本不删除、不替换。独立机器可读增量见 [REEVALUATION_EVENT_LEDGER.json](REEVALUATION_EVENT_LEDGER.json)。

## 4. 保存顺序和可复查边界

实际返回后，先将新 RESULT、两份 journals、REEVALUATION_COMPARISON、OWNER/OUTER、claim/terminal、认证可用性、前后加载身份及作者投影逐件保存，再制作有界流式完整包。新关键对象如下；它们的完整原件在受权用户的私有证据包内，公开版仅给安全的元字段投影。

| 新对象 | 字节 | SHA256 |
|---|---:|---|
| RESULT.json | 104694 | `3e98c86e8eea4f04bd1a31da6fd709e210f56ef35fabb31232d871b934fcf7e5` |
| PRIMARY_RETURNED.jsonl | 68890 | `3e1a040aa20618c15d018a398e3c0d384cf01f3d3459384b7a2268f860a677b0` |
| SCORES_RETURNED.jsonl | 67014 | `d229c8338b853c85a135c2395fe15b62f0c52022752d9c33e48452e7daaf20f2` |
| REEVALUATION_COMPARISON.json | 7896 | `127b7ba64a661e56f29a89a833994757b3f247337de884e1c945d3fd321af34d` |
| OWNER_RECEIPT.json | 1442 | `3556e9a8a153aa73c5fb5654393ffe074a9662afe819bf555b68cd4290b54e0c` |
| OUTER_RECEIPT.json | 1098 | `157b6e3b29bdb5fa8512e7d18bb448c8ef6e28176404d8ee63af57ce15258a41` |

公开目录不含原回答文本、gold 内容、provider 账号/端点、本机绝对路径或私有 Library 定位符。原 formal-evidence 源含实际账号绑定，保留在私包；公开清单给它的原字节身份，不能将公开子集称为无私有输入即可运行的完整环境。冻结前的方法稿按原字保留并明确标为历史预声明，实际结论以本报告和新回执为准。

这次结果支持的结论是：在所绑定的原程序、依赖及同一保存答案上，新增一次评分与原可见主结局及汇总相符，并已补齐一套明确标为 REEVALUATION 的完整新记录。它不消除原记录丢失的事实，不改变 R3 的资源失败，也不扩展到新的题目、模型配置或作者原性能协议。
