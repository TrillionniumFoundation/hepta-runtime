# 门禁通过后：新 metadata 上下文与实际 native 验证路线

这是一份后续计划，未 dispatch。当前门禁请求不执行以下任何步骤。

## 必须先取得的证据

root 先独立读回本次门禁的原 H 终态、gateway 原始 stdout、两份 ROG fence 文件及 parent/gate 身份。
要求 APPLICATION_OUTPUT_FENCED_DURABLE、各精确 SHA 和稳定目录绑定同时成立。
原 OUT 永久保留，不删除或复用。原 operator 继续记 UNKNOWN；应用门禁不被改写成管理层 retirement。

## 单独的新 metadata 操作

若上述条件成立，再冻结独立 source/request，单独请求 root GO。
新 OUT 拟固定为原 BASE/profile_context_after_application_fence_v1，使用新的专用元数据目标和 exclusive create。
新代码先只读认证已审核 fence 的完整 bytes/SHA 和 parent/gate 身份，再进行新的限定 byte restoration 与 NOT_READY proposal。
它不调用旧 H request、旧 runner 或旧 RESTORE_PROPOSE；不复用原 profile_context_v1；不改原请求/回执/历史。
可以复用已经冻结且审阅过的纯 metadata prepare_profile 模块，但所有新参数、输出身份、scope 和实际计数重新封存。

这项新操作在业务上仍包含重新进行 metadata 准备，必须如实计入新增成本，不能仅改 OUT/key 就假称没有重复。
它的授权前提发生了实质变化：已验证的应用门阻止旧 payload 的受约束输出，且 root 对新的独立请求作出明确、单独授权。
它不是原 UNKNOWN 操作的自动恢复或重发；原历史仍保留。若 gate 不通过，则不进入此计划。

## 已知最大新 metadata 工作

新 source 可沿已审核的原固定输入，声明完整新增工作，而不重跑实际资格：
3 个公开 ZIP 共195462 B；3 个保留私有 ZIP 共3233944 B。
controller/patch/authority/native 原归档合计178个成员逐字身份检查；不解码 checkpoint JSON 或 NPZ。
4 个保留 patch transcript 的 metadata JSON 读取，仅恢复已存在 patch packet bytes。
14 个 prepared 文件逐字恢复；旧 INPUT_BINDING 不改写成新准备实验。
随后的新 proposal 15 个源/协议文件和22个 proof 文件、最多32MiB读取，1个 retained runtime metadata member。
以上是后续源冻结的上限方案；本门禁执行不做任何上述读取、还原或 propose。
旧进程在 G 之前可能做过的解释器/源读取仍不能记为零。应用门通过后，原冻结程序不会越过 G 进行其归档还原/写入/propose；该结论继续依赖稳定目录不变式。

## 接回真实 pre-COMPLETE native 检查

新 proposal 仍为 NOT_READY，不自动填 claims_reviewed=true，不授予 native 或生产权限。
root 审阅新完整 pipeline、typed NA、world/law/objective、owner、original-executor 信任边界和具体 proposal 身份后，再冻结精确的 activation/admission 元数据。
之后为既已冻结的真实 pre-COMPLETE 故障窗检查单独 GO：
复用原 controller 和 exact 恢复的 patch image，不 build，不重复旧48次资格；
仅新目标限定的11次 controller +2次 patch，验证实际 native inverse、canonical 和完整原 gzip 字节恢复。
未知 native 返回或磁盘拒写仍 INDETERMINATE，不能宣称无条件持久回滚。
不会注册生产 endpoint，不改变 HeptaTrader 采用指针，不重算模型、solver、DP 或训练。

门禁包交付后继续准备这一个具体新 metadata 请求；不以 dossier 代替实际接线，也不越过上述逐阶段证据与 GO。
