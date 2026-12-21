# Typed behavior context与HIA范围预检：实现与验证

会话日期2026-12-20。本次实现独立研究host适配器，并实际调用根代理提供的HIA scope8。未修改线上服务或main，未重复Q147科学调用。

## 实现

behavior_context.py与两份JSON schema定义完整的模型家族、checkpoint、loader、tensor map、状态表示、Reset、观测律、动作、目标、数值profile、数据和依赖绑定身份；输出缓存复用或重算计划。原生整数图闭包仍使用已资格验证的HIA核。

修复了三个具体接口风险：真实Laya的64位graph高于2^53，wire必须是严格十进制字符串；public ctypes入口要求每参精确Python int且处于uint64范围，拒绝bool/负数/溢出/float/text；Laya完整checkpoint绑定base与adapter的组件摘要，只允许替换owner指定的编辑组件。

精确tensor/claim/cache映射拒绝未知名称。ACT-only不能声明raw PRICE Brier修复；PRICE编辑使ACT相关缓存失效。模型家族、Reset、observation、objective或其他上下文身份不一致在原生范围调用前拒绝。

输出始终scope_is_necessary_only=true、model_quality_proven=false、production_eligible=false。闭包可达仅为必要条件。

## 真实验证

| 执行 | 结果 |
| --- | --- |
| v1两后端 | 各30例通过；随后独立审阅发现public ctypes边界漏检，旧源码及收据保留 |
| v2独立BFS对照 | 33例通过，12次范围调用，CPU0.004500秒 |
| v2真实HIA | 33例通过，12次原生范围调用，CPU0.004458秒 |
| 真实Laya保存包 | binding和完整checkpoint摘要核对通过；4次原生范围调用符合预期；完整context保持拒绝 |

v2任务1a2963e5425-d253-1802、真实包任务1a2963f67c8-d253-1823均权威succeeded、exit0、完整输出。模型、Q147、训练、Actor/NDU调用均为0。功能测试完整context都是明确标记的synthetic fixtures，不能冒充模型准入。

当前adapter SHA：c0635f3747a2b49c76805d6d0c2dcf98c853840a571e00878a1b6ed6221ba6f9。
测试源码SHA：b4fb320d45704007c74b95b7a110d8f4a3dfe64826923c42e0796caa38b6c173。
HIA库SHA：faac0e0cc2f04fee9599ea0aa6555279cc0becf89fcfe011f1dd88e1794a0f49。

真实binding SHA为e9344f8e367da3c4adf66369bb897e364d26ecc0a1b9b6d2adad663feb275a6b，base+adapter组件摘要为e819df2caf6577a04e97ab630f13fe30f2000527b0c00d0cb1672fe0ae32885f，注册6个真实可编辑tensor。集成脚本SHA 56f8cad4bb8dc88fb3ce1c87b856f5bc1231e4000811989d16d7cfb9c7a4902a。

真实Laya包缺data manifest、完整numeric profile、observation law、完整representation和Reset适用性身份。实际解析拒绝SCHEMA_FIELDS，real_complete_context_admitted=false，没有用测试hash补齐。

## 尚未闭合的集成

现有Rust owner的readback-verified EvaluationSubject及完整manifest应成为OwnerArtifact的受信来源；实际注册loader应生成loaded BehaviorContext。这是已执行测试的host适配器，尚未声明线上MCP已连通全部loader/adoption。构造Python对象不等于独立checkpoint读回。

SHA检查依赖既有私有不可变的native库发布位置；本模块不替代native artifact owner。现有patch/restore仍由原HeptaRuntime owner负责，本次未新做权重patch/rollback实验。

host固定点检查只检返回一致性，闭包最小性依赖经过资格验证且SHA固定的HIA实例。测试callable不能单独成为真实HIA执行证据。

实际模型是否改善accuracy/Brier/NDU仍由原协议完整评估决定，33例接口测试和4次整数调用不能代替收益证据。具体最新可发布文件及SHA列在PUBLIC_FILES.json，排除history_v1，GitHub发布由根代理协调。
