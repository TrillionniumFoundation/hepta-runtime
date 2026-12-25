# 完整参数 generation 的准备、验证与拒绝恢复

本包把上一轮 25 个只读 α 系数分片接入一个完整模型的持久 manifest owner。
候选使用不可变 tensor artifacts；所有分片经过完整验证后，单个 SQLite
事务才能发布 generation 指针及完成记录。旧的 25 个 source owner 未被修改。
这解决的是完整快照的提交边界，不是跨 25 个数据库原子改写。

实际探针已经完成：修改一个真实 STOP 向量端点 pair 的两个 binary64 词，
通过既定正式 HIA code lease 执行一次实际点积，观察到输出区间精确增加
一个 Q48 单位。候选随后因缺少端到端质量证据被拒绝；完整父 manifest
仍是已发布 generation 0，全部分片权重逐字节保持不变。

## 实际验收

| 检查 | 实际结果 |
|---|---|
| 初始模型 | 来自已完成 105 查询 / 490 动作资格的同一 alpha33 两步 head，25 个分片 |
| 非零参数改动 | root 0 的 STOP 向量，第一个端点 pair；2 个词变化，其他 24 个分片完整 artifact 身份不变 |
| 原生验证 | 1 次 HIA 调用 / 1 个真实向量点积；与独立端点参考逐输出字节相等 |
| 可观察数值变化 | 上、下界都精确移动 `1 / 2^48`；不是把 no-op 当作编辑成功 |
| 质量判定 | `end-to-end-quality-evidence-missing`，拒绝发布 |
| 持久状态 | candidate generation 1 已记录为 rejected；publication generation 0、epoch 3、无 pending reservation |
| 父参数恢复检查 | 全部 25 个 tensor 字节相等，原 25 个 source owner 的完整头与物理身份不变 |
| 冷重放 | 释放新 code lease 后，在独立进程打开 1 个 generation owner 和 25 个 source owner，重放两次；0 gate / native / artifact-backend 调用 |
| 执行成本 | self CPU 1.4379 s，child CPU 2.9055 s，wall 4.3832 s，3 个正式 worker 调用，303 次 artifact-backend 读取 |

复用了已 admission 的代码 artifact
`5a8161f4dfc1ae2463f082e6983fb004ed26d8af1eb0ac86d3effaff823a95f0`。
先检查原 lease 已正式释放，再通过原服务 API 取得不同 ID 的新 lease，
核对同一 code generation 与完整 artifact 身份。没有重新编译、再次运行
formal admission、提高 VM 限额或申请新云账号。新 lease 已正式释放。

父 STOP tensor 的 SHA 是
`c8dce1761a1d37f5c31ba7302eab381701f88858bac445f5b9162ddec03299db`，
候选为
`bb8bd32663d98d26cdbf21751f0a5c837dc37aa6032fbaa726819bfec200936f`。
它们各为 528 B，原始字节保留在授权私有工件中，不随本包发布。

候选只是一次事先固定的事务探针。一个点积的数值变化没有给出全策略质量
改善证据，也没有尝试用该变化挑选候选。真实 gate 的 profile 不能授予
model promotion。父 generation 是此前的 normalized alpha33 两步 head；
保留它不等于把整个策略回滚到原 E6 decoder。

## 完整 manifest 与编辑关系

`manifest_contract.py` 规定了完整、带类型的合同和 manifest。合同绑定：

- 原 source binding 与原 source owner binding；
- 原模型、数据、科学协议、control profile 和 native code；
- 完整有序分片坐标、动作范围与长度；
- 独立质量合同、实际加载的 validator 源身份和使用范围。

本 profile 最多 64 个分片，每片仍最多 64 个 33 维向量。一个计划最多
512 个端点 pair，即最多 1,024 个词；每个 pair 都必须保持 Q48 网格、
`[-24,1]` 范围、顺序和 width<=1 条件。

候选 manifest 包含所有分片，不只包含变化项。每次准备同时读取并验证父
与候选的全部 tensor 内容，核对完整 artifact SHA、长度和端点词。精确
before/after 计划需要排序、坐标唯一，并逐词解释候选与父之间的全部差异。
未声明的变化、错误 before、漏掉的分片、重复范围、相同字节但未经声明的
artifact 身份替换都会被拒绝。

派生 manifest 明确记录 `endpoint-edit`、父 manifest SHA 和计划 SHA。
它不会冒充未修改的精确 α 编译工件。当前合同不允许顺便改变模型形状、
posterior 来源、control、费用规则或代码 profile。

## 持久提交协议

`generation_owner.py` 保存物理文件绑定、UUID、namespace、完整合同、所有
不可变 generations、操作记录及 reader leases。相同 namespace、数据库
拷贝或相同 tensor 字节不能替代原物理 owner。

准备成功会分配一个不复用的 candidate generation，在同一 SQLite 事务中
记录完整请求并保留 reservation。publication 指针仍指向父 generation。
每个请求 key 绑定完整 canonical typed wire；相同 key 的不同请求会拒绝。

验证开始前，owner 先持久化完整 context、evidence SHA、validation head 和
gate dispatch 区间。只有这一步成功后才调用受信任 validator。回执必须
绑定完整 context；调用方不能传一个裸 `accepted` 标志来替代质量判定。
实际 probe gate 的数值检查与质量拒绝是两个不同结论。

validator 返回后，owner 再检查父与候选所有 tensor、持久 manifest、原请求
和保留的 head。接受时，完整 candidate 指针和终态操作记录在**同一** SQLite
事务中写入；拒绝时，清除 pending，记录 rejected，并保留完整父 publication。
这避免了“更新了指针但没有排他完成记录”的窗口。

未知验证状态保留原 intent，不会被自动重试或转换为 absence。已完成重放
验证持久日志、verdict、evidence 和 manifest 身份，不再次调用 validator。
返回的旧完成记录也明确标记为历史结果，不暗示当前 head 永远停留在那个
历史 generation。

reader lease 一次绑定一个完整 immutable generation。新 generation 发布后，
旧 reader 仍取得原来的所有分片；新 reader 取得新 generation 的完整分片。
读到一半被释放的 lease 不会返回部分 view。当前实现不删除旧 generations，
也不实现垃圾回收或迁移；这些资源保留行为需由后续独立协议处理。

## 36 项有限故障与并发检查

`qualification_synthetic_v1` 的 32 项检查覆盖完整 manifest、计划真实性、
control 身份、跨 DB/数据库拷贝、整代接受、整代拒绝、旧/新 reader、已完成
重放、未完成验证、中途换 tensor 或 manifest、错误 gate 身份及两个独立
SQLite 连接的并发准备。使用 7 个隔离 synthetic fixtures，7 次 test gate。

`qualification_completion_v1` 补上 4 项具体完成边界检查：

- 第一个 gate 仍在运行时，第二个连接必须拒绝，最终只有 1 次 gate dispatch
  和 1 个 terminal operation；
- publication 已提交但调用者丢失回复，新连接重放不产生第二次 gate 或发布；
- reader 在读取期间被另一个连接释放，完整 view 不被返回；
- 完成记录被损坏时，拒绝重放，也不重新执行 gate。

补充检查使用 4 个隔离 fixtures、3 次 test gate。合计 36 项 synthetic
检查、10 次 test gate，0 native、0 真实模型输入。接受分支仅证明事务和
reader 语义，不能替代真实 checkpoint 的质量接受证据。

真实 probe 单列为 `qualification_actual_v1/RESULT.json`：1 次 actual gate、
1 次 native，2 个宿主端点参考点积。没有原 Actor、原 teacher DP、新 α 编译、
新世界或训练梯度。原 E6 权重和原 source owner 未修改。

## 实现边界

参数算术由此前正式资格的 HIA 内核执行，generation 持久控制由 Runtime
宿主的 SQLite 事务执行。本包没有声称把 SQLite 编译为 HIA，或把多库写入
变成一项硬件原子操作。

artifact backend 必须保留已发出的 immutable 内容身份；每次完整读取仍
检查实际 SHA 和字节。故障测试能证明验证期间的换块被拒绝，但不会把恶意
绕过 API 直接修改全部本地状态描述成受本协议保护。部署调用者负责安装
冻结源码与合法 backend，代码源 pin 不代替一个受信任的加载环境。

本轮“回滚”指拒绝已准备、已实际数值验证的候选，解除 pending 并保留父
publication。候选从未成为正式 active policy；没有必要先破坏父模型再做
逆编辑。对一个已经被接受、随后发现质量问题的 live generation 进行恢复，
以及生产质量 gate、全策略训练比较与部署适配，仍是另外的明确操作合同。

## 发布与复现

`PUBLISH_MANIFEST_GENERATION_V1.json` 是唯一发布 allowlist。仅发布源码、
合同说明和聚合回执。实际权重、before/after 原词、私有 manifest、数据库、
artifact handles、code leases、worker 状态与二进制均不入 Git。

在固定依赖及授权私有工件可用时，顺序执行 `qualify_generation.py`、
`qualify_completion_races.py` 和 `qualify_actual.py`。实际验收需要原已发布
max-affine package 的 source pins、原 25 个 owner 以及正式 code slot；
没有资格路径时应停止，不能用相同文件名猜测后端身份或重新造一个原 lease。
输出目录必须新建且独占；任何未知执行都只能继续核查其原持久记录。
