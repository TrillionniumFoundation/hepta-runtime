# 管理员限定的 ACT2 B-cache 原生质量评价

HeptaRuntime 的 native weight provider 可以在已经绑定的 ACT2 缓存上执行 HIA 质量评价。实际路径为 Rust MCP、受监督的 client、AF_UNIX worker、typed native Session、官方 owned lease 和固定 kernel。调用者只能选择管理员登记的候选身份，不能提供权重字节、缓存路径、函数或 service 权限。

本切片限定三候选和72行缓存。它用已经捕获并验证的 BASE、inner-A 和 B 计算两个标量乘法及加法，返回 ACT2 logits。它不重算 encoder/base/A，也不实现新的 v2/softmax 或任意 B 的质量评价。

## 管理员合同和调用

旧authority v1三角色路径保持。新接口使用以下身份：

| 层 | 身份 |
| --- | --- |
| provider | hia_owned_v1 |
| authority | hepta.weight.native-quality-authority-manifest.v2 |
| lifecycle | hepta.weight.native-owned-quality.v2 |
| cache contract | hepta.weight.act2-b-cache-quality-contract.v1 |
| analysis kind | act2_b_cache_quality.v1 |

管理员manifest绑定worker package、Hepta source、service roots和quality contract摘要。合同包含48个固定输入角色、三份完整9988B adapter、function cache key、decision evidence key、kernel image/ABI/signature和四个固定门。文件读取逐项检查批准roots、普通文件、所有者、写权限、长度、摘要及读取期间身份稳定。

调用示意：

```json
{
  "session_id": "<original admitted session>",
  "request_id": "<one durable request id>",
  "op": "analyze",
  "params": {
    "analysis_kind": "act2_b_cache_quality.v1",
    "expected_contract_sha256": "<administrator contract SHA256>",
    "candidate_ref": {"key": "<registered candidate key>"},
    "timeout_ms": 120000
  }
}
```

候选为original_actual、stage_actual、inverse_actual。candidate key绑定profile、完整官方artifact reference和metadata。原始/inverse即使字节相同，也保留不同来源身份。通用probe不获得quality执行权限，caller附加BASE路径或私有bytes会被拒绝。

## 批次与状态

每批在同一生命周期排他锁下先核完整72次预算，保存intent和row keys，再逐行执行20B输入、8B输出的固定act2_b2_rne。官方buffer的lease、generation、function、argument和termination metadata全部核验。完成后再次核缓存、候选、kernel bytes及完整canonical kernel metadata。

完整576B logits必须逐字匹配同候选、同源、同numeric/profile/labels的历史记录，才允许复用旧v2；没有新概率计算。ACT2目标来自int(not parent_correct)，不使用PRICE的多分类target_class。未知推荐、OOD/None和缺失证据不能计入覆盖。

| 返回 | 含义 |
| --- | --- |
| EVALUATED + ACCEPT/REJECT | 实际完整72行及来源门通过，报告固定质量结论 |
| NOT_EVALUATED | 事前证据或预算不足；decision为null |
| UNKNOWN | 原调用或事后证据未确认；保留前缀，禁止换key自动重发 |

四门保护PRICE输入上ACT2前256B、ACT40 raw正确数、旧v2推荐成本和覆盖数。PRICE门不是PRICE预测头质量。原key完成回放不新增调用；未完成批次、close intent及丢失原owner handle均阻止新的执行。close ACK、owned cleanup、worker终态分别记录。

## 实际资格

资格使用固定Runtime binary SHA256 d9145aec4c88cb00fe7e11e8f0f6925b8f10e81a84388577019d50514c1d0ee8，来源73e12d840c9c9a8c47661c0432483d820b01d010。这个旧binary身份没有改标为新提交。

原driver完成original72后，在记录层错误比较transport附加cost而失败。随后只读审计也纠正了driver对官方request ID的误解：官方键是runtime/加批次row ID摘要。新桥只剥离严格限定的cost字段，并连接原lifecycle intent/done、owner/acquisition、官方请求/完成结果和实际buffer。原72完整只读复核通过，没有重跑，原整轮仍保留failed。

剩余144使用新的独立service、slot、owner和session。stage后重启controller复用原worker；两次同key保持原client/result且0新增owned，changed-content同key拒绝，144预算耗尽后NOT_EVALUATED/null，最终0active/0pending。

| 候选 | owned行数 | 实际结论 | 归属 |
| --- | ---: | --- | --- |
| original_actual | 72 | 四门通过，ACCEPT | 原failed资格中完成且只读审计通过的前缀 |
| stage_actual | 72 | 仅PRICE输入上ACT2字节门失败，REJECT | 新剩余144资格 |
| inverse_actual | 72 | 四门通过，ACCEPT | 新剩余144资格 |

三者ACT raw正确20/40、旧v2覆盖40/40、推荐成本1/2。两会话合计216 owned，两轮各有2 Core+2 native零输入准入；合计4 Core、220 native，其中216 owned。新session有6个串行client终态；旧session另有4个不同client。不能称原单会话216成功。

这是固定候选的工程控制，不是新holdout、模型收益改善或生产adopt。本资格没有重新执行native patch/inverse控制器；此前编辑/回滚证据保持各自范围。

## 回归和成本

v1的32项quality synthetic加原8项cleanup通过；v2的33项通过；v3仅对新增canonical类型边界扩展同一真实_after fixture并执行这一项一次。没有把分版本运行写成最终版本整套重跑。

新资格wall（含cleanup）26.267661524秒，stage/inverse worker wall为8.761537754、8.143836437秒。不同进程成本不能相加冒称总CPU或通用加速比。4.5GiB仅为coordinator、worker和串行client三个cgroup限额之和；不含SSH、metadata、supervisor额外开销，不是整个host上界。

详见qualification/act2_b_cache_v1的源码、PUBLIC_RESULT.json、PUBLIC_PROTOCOL.json和SOURCE_IDENTITY.json。完整真实protocol、buffers、weights/cache、SQLite/journal、终态和失败保存在私有证据包；公开文件不含私有账户路径或权重/features/logits原字。

## Qualified patch-to-quality compensation

The bounded controller qualification in [qualification/fixed_copy_transaction_v1](qualification/fixed_copy_transaction_v1/README.md) now connects actual patch bytes to this quality role. Its successful q2 executed 2 owned patches and 144 owned quality rows, rejected the predeclared failing control, and restored the complete adapter and all 72 logits. Actual Rust page reads and official artifact put/ref equality bind both handoffs.

The original failed q1 and its one completed patch are retained. The successful q2 is a separate complete attempt; this is two sessions coordinated by a compensation journal, not cross-store ACID, arbitrary-B validation, production adoption, or live-service deployment. The three production provider modules were unchanged by this qualification.
