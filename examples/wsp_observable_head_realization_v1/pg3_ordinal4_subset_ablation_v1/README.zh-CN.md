# PG3 ordinal 4 六子集实际消融：冻结包，尚未执行

本包将两件工作分开：六个固定存储词子集的实际评价，以及已经完成的 PG3 A/B 原件归档。均只复用原数据和原数字运行环境。没有更新 Git ref，没有运行资格、梯度、Actor、价值或风险递推。

## 固定科学对象

source_v1/PROTOCOL_FROZEN.json 固定 ordinal 4。mask1..6 对应 WAIT/READ/REPAIR 三位的六个非空真子集；mask0/A 与 mask7/完整PG4 复用旧实际完整价值和风险。完整PG4以及ordinal5的旧拒绝结果不变，直接编辑B4也不变。新文件 candidate_04.json.gz 在本包命名空间表示 mask4（仅REPAIR），不是旧PG3ordinal4；所有报告明确 source_endpoint_ordinal=4 与 subset_mask。

source_v1/actor.py 仅扩大两个计数上限，原MatMult/输出词门不变。legacy_risk.py 仅扩大本次六臂总工作上限，原 posterior Bernoulli、stored_fee、eta、tail 规则不变。source_v1/matched_contract.py 逐字复用同五门。源差分、AST、旧15件元数据读回身份在evidence目录。一次静态差分检查误写诊断字符串导致失败，改正的是检查器，科学源没变；此失败已保留，且从未执行资格或科学函数。

## 三个独立 GO

1. transport/SOURCE_STAGE_H_REQUEST.json 先按已绑定416652字节 CARRIER.json 的严格base64，用既有 H binary_write、expected_version=absent 写入唯一 carrier 路径，再执行一次byte-stage。35件新源/control/retention文件逐字回读；275个现存原输入和依赖、共244295248字节只流式哈希，不解码数组、不导入NumPy、不创建科学attempt。新源目录不能放ROOT_REVIEW或额外文件。
2. 根审stage后才可发送 transport/QUALIFY_H_REQUEST_PENDING_GO.json：14项纯toy控制资格、8次toyJSON materialization、10个预定拒绝，无实际模型/图/数据。成功并reap后，按 source_v1/materialize_request.py 的显式完整hash参数，将 control_v1/SUBSETS_CONTEXT_FROZEN.json 与实际qualification COMPLETE/OWNER_RESULT绑定，create-only生成唯一SUBSETS_REQUEST_FROZEN.json与H请求；它不dispatch。根再核该具体请求后执行一次六臂。
3. transport/RETENTION_H_REQUEST_PENDING_GO.json 独立归档旧PG3 A/B；不要求新qualification或六臂先跑。retention_v1 仅stdlib，451原文件14862193字节加6次小元数据预读，创建两个ZIP_STORED并逐成员SHA复验。完整原A266件science记录、原B171件science记录，加各自MANIFEST/COMPLETE和五件owner日志均覆盖。归档含旧ordinal5，不作为新候选。若原目录出现不在已冻结白名单中的文件，归档拒绝，保留原目录及部分新输出，不删文件。

唯一science key: wsp-pg3-ordinal4-subsets-20261215-5177-v1。独立QUALIFY和retention key在其请求内。UNKNOWN只观察原job，不换key重跑。当前本包没有任何H过程启动。

## 预算

实际六臂为1CPU、1GiB AS、CPU180s、科学接受210s、alarm225s、owner235+5s、H260s。105462 predict，384 value与384risk pass，180792价值状态更新。0新H/梯度/训练/native/solver/图/世界/seed/threshold；A和全集不做新价值风险DP。原字门失败会保留已发生的部分候选调用，不能假记0。

原风险内存/原子上限保留：1458atoms/state，250000atoms/policy-world；本次六臂总混合terms最多48000000，七个新汇总臂的root混合terms最多653184。无截断、抽样或epsilon救济。基于上次两候选实际完成11.2559s，扩大后的有限预算有余量，但并不承诺本次一定完成。

## 输出与边界

每臂保存序列化模型、全部实际action/score/B/logit/mass-bank摘要、64组value/risk和四组完整mixture门。FACTORIAL_CONTRASTS保存三坐标12条件效应与7个Möbius交互；八角点缺任何一个均不报告完整因子分析。CVaR先混合再求，不按逐根CVaR取均值替代。

本次是已暴露development32上的参数干预，不能称fresh holdout；不宣称统计显著或神经元的唯一因果解释；不根据结果自动选新子集，不回改原PG3门槛。
