# V2：尚未执行的严格输入状态校验修订

V1 源manifest b111baf022ab0685783869c196500378effc1e64 / SHA4b83dacd36576200264d0fb112b4eec25b665afdcf76ee5587ba730a4d68224b，原协议b1883c99dde910212b452597e7402d36572d7ba5b32694c095965008dbf73ab7全部保留。Root确认V1未stage/build/qualification/native执行。

三处严格validator修复：
1. 原REVOKED分支只要求active artifact属于{parent,candidate}，没有与active generation成对绑定。现在按active==parent选择parent摘要，否则选择candidate摘要；上游约束其active只能为这两者。
2. ACCEPTED补candidate>parent，排除parent=candidate的伪造前态，否则原REVOKE会生成被state_valid拒绝的后态。
3. RESTORED补candidate>parent，落实active=high_water>candidate>original_parent>0。

正常可达链、全部科学风险门、scale、4组×16世界、192证书语义、ABI布局、compiler/support和资源限额均不变。新增4个拒绝例：两种generation/artifact交叉、ACCEPTED两代相等、RESTORED父代高于候选代。都要求INVALID_STATE、输入不变、输出哨兵不变。最终固定52次：17合法状态返回、35拒绝，2个ABI高32位alias例不变。0旧资格重跑。

只含前两个artifact例的预发布V2草稿manifest57b3aefe2f4efc3e93697eda98727561ef6c99a5（协议0a75ccfa…）也保留，未执行，已被本最终V2替代。它不是当前可执行来源。

其余变更为计数48→52、任务目录/三operator keys的v2隔离、派生哈希，以及明确INSPECT是候选/计划/目标/证据预绑定之后的事务打开，不是原生自主规划。

当前最终V2仍0 Python AST/import、0case构造、0build/native/model/DP。Root审阅发布并GO后才可执行。
