# norm90 r3：页模块已完成，merge 输入准入拒绝

## 独审结果

保存产物独审通过，原 r3 资格作业仍保持失败。这不是完整 90-case 资格成功，也不授权继续执行。

原作业在 ROG 上真实 exit 1，输出完整、持久且终态确认，没有 provider timeout。页模块已经完成其 33 个固定案例，对同一程序分别作 baseline/candidate 比较，因此保存证据包含 66 次 VM 与 66 次原生调用。之后第二模块提交 workload 时被正常接口拒绝，尚未进入 merge Core candidate、编译或执行。

| 已完成的页证据 | 唯一案例数 | 保存观察数 |
| --- | ---: | ---: |
| 有完整预定整数输出的案例 | 20 | 80 |
| 原数值 oracle 为 null，但要求哨兵不变且丢弃结果 | 13 | 52 |
| 仅拒绝／丢弃、没有输出值 oracle | 0 | 0 |
| 合计 | 33 | 132 |

每个保存观察的返回码、只读输入哈希、输出范围及合格输出哈希，都与冻结 fixture 独立比对。13 个拒绝案例的哨兵一致，证明的是原拒绝合同，不把其输出解释为有效范数。保存输出由原 runner 报告，本审没有再次运行 kernel，也没有重新物理读取原调用的缓冲区。

## 精确失败原因

最后一对调用是 hia_artifact 的完整 INTENT／RETURN。原 source.kind 为 utf8，source.text 是 **97,914 个 ASCII 字节的 merge workload JSON**。它与已保存 merge.WORKLOAD.json 的 JSON 对象一致。

返回错误为：

- code：E_HIA_SCHEMA
- phase：admission
- message：arguments.source.text: string length is outside limits

被拒绝对象不是 15,868 B 的 merge ASM。调整后续传输时，应使用固定 SDK 允许的文件输入合同，保留原数学、fixture 和验收门；本审不执行任何后续版本。

## 保存数据交叉核验

私有原件 ZIP 为 1,038,852 B，SHA-256 ea4340c221d8c476f38bb3031c62f6229e5501e7ed4618185bcd8cc6229f3277。其 207 个成员包含 204 个原文件、5,475,578 B 原内容，另有本次归档源码、请求与成员清单。原件归档前后逐哈希一致；本地回收再次验证全部成员及 ZIP CRC。归档是逐文件稳定快照，不冒充跨文件原子快照。

本审在该原件的本地副本上核对：

- 63 个原源码冻结绑定、90 条原 fixture 记录和 33 条页消费记录。
- 63 条原日志，其中 23 对工具 INTENT／RETURN 全部配对；2 次编译返回、2 个 VM batch、2 个 native batch，以及 1 次 acquire／release 均有保存记录。
- SQLite 的 15 个请求返回对象与原日志逐对象一致，全部为 completed。最后的 completed 表示拒绝响应已经持久返回，不表示被拒绝任务成功。
- 62 条 artifact 记录的原内容 SHA，以及其 metadata 内容键；原 measurement artifact 与保存页报告一致。
- 原只读 SQLite quick_check 通过；全归档无 WAL／SHM。该核对使用 mode=ro、immutable=1 的本地原字副本，没有打开远端活动数据库。
- 唯一页 lease 已 inactive；slot 为 generation 1／epoch 1，保留 generation 0 和 1；原 execution budget owner 为空。

原 outer 的 all_target_children_known_terminal=null 原字保留。完整日志及四个 batch 返回支持“已记录页调用均完成”，本审没有把它扩张为任意未观察历史进程均不存在，也没有退休或重放原任务。

## 本次只读工作与保存方式

唯一远端归档作业正常 exit 0；源码内墙时 35 秒、外部 40 秒，CPU 25／26 秒，地址空间 256 MiB。实际保存收据前耗时约 0.152 秒。它只复制、散列和压缩原文件，未实例化 SDK、未打开 SQL、未导入模型、未编译或调用 VM／native。

本地独审最终耗时约 0.314 秒。读者程序的前三版分别因错误假定 source.kind、SQL key 形式、artifact 文件名形式而拒绝；它们均是本次只读审计器的实现问题，已经保留原源码和失败回执。修正依据固定 Hepta 329f2fa161091262ae6f24bff91256a66047e4f5 的原 service/store/wire 源码，没有修改原 SDK、原科学源或原数据，没有重做 norm 或模型。

原 SQL、全部 artifact、page.SUBJECT、原日志和能力引用已保存到私有 Library 原件；公开树只提供新审查、只读检查器及明确的安全字段投影。PUBLIC_TOOL_OBSERVATIONS.json 不称原工具原字，未公开原 capability URI、launch nonce 或私有 Library 身份。完整成员原字只在私有原件中保留。

这里的成功是固定页案例的保存证据核验。它不是全部 90-case 成功、原生全域精化证明、582 项实际权重全镜像范数资格、Pocket 模型前向验证，或 Brier／ACT／NDU／收益提升。
