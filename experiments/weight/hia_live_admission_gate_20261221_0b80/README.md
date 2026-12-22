# Live v8 HIA 原生准入门：固定记录、原生执行和 epoch 边界补充
日期：2026-12-21。状态：科研接口功能资格完成；真实 A 候选拒绝；未生产采用。

## 结果
本事件把已有客户端 admission.assess 中有界、可执行的身份与质量拒绝逻辑移入当前已发布 HIA v8 的纯整数函数。实际使用正式 hia_artifact → hia_context → hia_candidate → hia_verify → hia_emit → hia_evaluate 路径，没有改运行时权限、配置或 schema 字符串。两个导出分别有 128 和 108 个 u32 参数，未超过实际函数参数上限。

原 v1 冻结 28 条原始记录，每条分别调用 identity 与 quality 导出，共 56 个固定用例；同一 Core/同一 ELF 同时作为 baseline 和 candidate，仅验证功能正确性。实际完成 112 次 native、112 次 VM，四通道 224 个逐例输出完全相等。2 条合成正控制仅达到此有界合同的 review-eligible；26 条拒绝。真实 A 的 identity_mask=0，quality_mask=25231552，拒绝原因完整保留：CORE_SCHEMA_UNSUPPORTED、ENTRY_ABI_UNSUPPORTED、INDEPENDENT_REGRESSION、NDU_UNPRICED、RATIONAL_UNSUPPORTED。

独立审阅发现原 Python 参考在单边 epoch 缺失或空串时漏记 EPOCH_MISMATCH，HIA 本身已按声明的“无效摘要归零”语义无条件比较。原 28 条没有此边界；其源码、协议、expected 与结果全部保留原字。v2 另冻结 4 条记录/8 用例，只修新的 raw_reference_v2.py；同一 Core、同一 46584 字节 ELF 完成 16 次 native、16 次 VM，32 个输出完全相等。四条 identity_mask 均为 278532；quality_mask 为 [16,16,0,0]。旧/新参考均拒绝这些记录，仅拒绝位差 16384。没有宣称任意无效 JSON 的普遍位图等价。

合计 128 次 native、128 次 VM、256 个逐例四通道观测，0 个 mismatch；0 次 Actor、DP、fit、adopt。数值资格通过不代表模型质量通过，不代表 NDU 净收益已证明。

## 精确输入与绑定范围
identity 导出比较完整 8×u32 SHA-256 limbs，不截断摘要；核对记录、candidate、parent、science/numerical/NDU 绑定、完整 epoch 摘要及 u64 代际。十进制长度只使用 10^1 到 10^19 阈值，避免 10^20 溢出。两次无状态调用的记录配对由客户端用同一完整 record SHA 与冻结 workload 保证。HIA 不解析原 JSON、不验证文件来源真实性、不替代证据获取和信任链。

quality 导出核对 schema/ABI 支持域、对象字段形状、类型/范围、计数一致性、双 law 负根与负状态、数值资格和成本状态。每个 count 在加总之前检查为整数且位于 [0,10^9]，三项根计数总和最多 3×10^9。两 law 分别独立判定，不以均值抵销局部负状态或负根。

有理数只接受规范的符号、u64 无符号分子和严格正 u64 分母。本门只需要符号、零值、范围与分母合法性，不进行未受限交叉乘法。原 exact DP Fraction 超出范围时明确 RATIONAL_UNSUPPORTED；保留原完整 Fraction，不转为 F64、不截断。真实 A 的两项 mean Fraction 在本 ABI 下超界，因此额外拒绝；其既有退化和未定价拒绝原因仍全部存在。unknown/null 成本绝不当作零成本。

原始 JSON→typed 字段转换仍是外层代码；字段范围与全部摘要相等性在 HIA 内实际执行。两导出只是当前 A 研究 schema 的有界实现，不是完整 UtilityContributionV1。既有 NDU 契约要求 objective/legal-set/generation 一致、必要 contribution 与价格齐全、聚合 policy digest 绑定、资源只计一次、rollback 新代际；本事件未接入整个生产目标系统。

## 原始错误与独立补充
首次提交 123434 字符的 pretty WORKLOAD，被正式 hia_artifact 的 65536 字符 inline 上限在作业派发前拒绝，0 native/VM。保留失败与 TRANSPORT_AMENDMENT.json；只用合法 JSON 空白压缩得到 59014 字节传输工件，解析后的 56 用例逐项相等。没有改输入、期望、源码、profile 或 read roots。

v1 协议 SHA：1f94789f5564a21df50febdf44e069b09156dd9d699564f92c41266e1651cf5a
v2 协议 SHA：35c889a8e705fee9c1133add543c3d23d124292adb2c87d8b24d9eba433d29f9
HIA 源 SHA：9ee31c2c1c9125c5104fea04249b54b5df15dbc50117b33bd3a7d4812aa28e13
canonical Core SHA：8338290f0a3c2a6b82f7ae1f1349b5863b6b99de04dbe5c19d42e26620904c8d
46584B native SHA：e0aec7c8f0715bb57644e691cf1f53f8d965148442a37fb247a718a513fbc625

v1 主求值 job：x230 / 1a29a167202-d253-5624。
v2 补充求值 job：x230 / 1a29a1c77f6-d253-56d0。
两者均独立取得成功终态、exit0、termination_confirmed 和完整 measurements；这里的成功严格指固定用例功能资格。
v1 独立读回 SHA：cab8e49ce03f37fad2d7bb4b08c36d2407530d951f61bec29912610347ed38e1
v2 独立读回 SHA：0b1b1d81ded94dc59f973e53a408c2216931db47b7a061d550983ef0ec3a00be
原 28 文件与输入 48 项、补充相关 pin 52 项均逐字哈希核验。

## 成本与解释边界
v1 两路 native 调用时间合计 3361886 ns（包含 ctypes）；对应子进程 wall 合计 226942142 ns；VM 参考 wall 15367457258 ns；evaluation wall 17237984373 ns。
v2 native 调用合计 480297 ns；子进程 wall 179715112 ns；VM wall 2683160494 ns；evaluation wall 4279910526 ns。
这些是同一工件的功能验证开销，不是优化加速证据。无 warmup，repetitions=1，不根据两次噪声时间宣称性能提升。

完整 cost ledger 是该运行时既有累计前缀（v1 2091 条、v2 2107 条），不能全部归为本研究。本任务保留完整私有原件与摘要，但不将累计前缀简单相加为新增成本。外部/全搜索成本不完整，NDU 净优化收益未证明。

## 与真实模型质量及回滚入口的关系
真实 A 的已有科学评估仍为 independent law 4 个负根、660 个负状态；learned law 的局部改进不能覆盖这一拒绝。A 使用的 v9 borrowed-bytes 全 Q 交换与本事件 v8 scalar ABI 也不同。所有真实 A 的 identity、source、generation、epoch、protocol、result 摘要来自已经冻结的证据，未重跑 Actor 或 DP。

前序真实 80B F32 safetensors 的 MCP patch/restore、完整回滚以及实际 A immutable refusal 已单独归档。本事件把客户端准入核心转为正式 HIA 可执行纯整数模块；没有给服务器新增质量 schema 强制语义，没有自动接入生产 patch/adopt。原始证据真实性、两次调用一致性、事务 CAS、隔离文件回滚仍由显式客户端协调。本门接纳合成正控制也不授予执行权限。

源码合同、typed adapter、独立 raw reference、生成器、原 HIA、协议、固定 workload/expected、全部原生/VM measurements、private tool records、原始累计 cost、实际 ELF 和 readback 审计保存在完整 Library 包。Git 只发布研究源、协议、固定期望、摘要和可审计结果；原始累计私有成本记录不作为公开增量。
