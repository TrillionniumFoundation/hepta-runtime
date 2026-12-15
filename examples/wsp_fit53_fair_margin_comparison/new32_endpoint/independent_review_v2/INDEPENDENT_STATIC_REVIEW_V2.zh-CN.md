# 固定 LP/PG 对原 new32 的最终 v2 独立静态审阅

## 结论

**PASS_STATIC_SCOPE_ACTUAL_EXECUTION_PENDING。** 最终v2来源、数值接线和实际请求一致；建议根完成发布、读回和原单次执行授权后使用准确请求。审阅者未派发。

最终seal为 `cf5e77bc92b8a466e3402271441ac7401f2a16a5045e61ca00a7ae9eeb09815a`，协议为 `f17d0404b866cbb89447fe6442bb01b5a42b1d16b6e22eae6544e136fb7afe29`。实际binding/request为 `245ce31d4c97edad39d669b32825084a40d27489469a6991ff641e7d46b07294` / `df66d9429b17f3122a74a9f0940ecd99435ff4d33ee37518afdfc5e32daa7a48`。21成员全部匹配，seal和实际元数据另核。

## 已关闭问题

v1在写COMPLETE前检查230秒，却不能证明写入及fsync也在230秒内结束。v2在全部评价、summary、RESULT、MANIFEST完成后记录验收时点并要求不超过230秒；之后仅序列化和持久化完成信息。协议明确收尾可能晚于230秒，保留240秒alarm和270秒外层约束。COMPLETE存在本身不足以接受，还需原job成功及完整字节读回。这与代码一致。

v2首次草稿的binding模板残留旧协议SHA，实际binding一直正确。最终模板已修，seal及两份实际绑定重新计算；未重复AST或科学。v1及预发布草稿保留。

单文件16MiB约束位于原common.write首项检查。Output.save先查累计128MiB再调用它，原实现没有缺失单文件门禁。

## 接线与数学

232个原角色覆盖32世界、15066状态、两条固定law及原A的完整前向/值/占据/风险。精确角色集合逐文件只读一次；必须完成全体，不能接收筛选子集。三份完整checkpoint按冻结gzip/canonical身份读取，147Q词之外的完整canonical和49B存储词均不变。

每状态两次完整Actor.predict，共30132次，没有用缓存H矩阵乘替代前向。mass/bank逐态相同且有序SHA绑定原A，p/logit/terminal score逐词匹配原A。原A复用、内部H不独审的边界明确。

mass长度断言已追到独立读回的原私有joint_deploy：4445B，SHA `c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26`。prior_mass创建n_grid+2，renewal通过固定table与逐元素观察传播，再生成9维bank。对非Q完全不变、已有同状态完整执行证据的固定母本，断言有来源。审阅未新解码checkpoint去证明所有未用table方阵，不推广到损坏artifact；私有原文不入此包。

finite_value与risk等三旧helper逐字不变。固定law沿整轨迹，主值用精确归一化stored概率、原terminal reward及stored fee，Q只选动作。两候选×32世界×两law为128值DP/60264状态更新、128occupancy/PDI、128风险递推。全部state-law差保留，候选占据不能替代受保护状态。

风险为stored posterior Bernoulli终端收益减terminal charge，并以fee eta和stored reward舍入修正核对均值。它与主价值分开；平均每世界CVaR不冒充pooled CVaR。Brier分清软目标误差和Bernoulli期望，固定A权重下相同，自身占据另算。

## 范围

原LP worker失败保持，LP只用另有历史证据归属的恢复端点；PG只用原候选。不重选尺度/种子/目标，不造候选、不安装模型。new32结果已曝光，不能称未触碰测试、当前pocket4模型、实盘或一般NDU最优性。

审阅只读源码/控制元数据及SHA；producer import、AST、checkpoint/NPZ解码、模型、DP、solver、native、科学dispatch、Git API、ref修改均0。根的一次10文件AST资格没有被重复。实际环境、阶段准备和结果仍以原权威执行收据为准。
