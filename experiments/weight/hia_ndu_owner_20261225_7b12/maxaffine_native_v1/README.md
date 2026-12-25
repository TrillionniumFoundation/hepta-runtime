# 实际 α 权重 × 33 维 belief 的 HIA 原生验收

本包补上了“原生只接收预先算好的分数”之后的一段执行链：HIA 读取实际
系数端点权重与 belief，逐项相乘、求和、取向量最大值；完整只读 owner
适配器再合成跨块动作值，验证精确参考包含关系及原 first-index tie 规则。
实际验收已经完成，生产采用权限始终为 `DENY_ALL`。

## 实际结果

源工件是 alpha33 v2 的唯一正式云执行结果：原第一开发世界
`development_000`，三个固定根为物理状态 0、1、5，规划深度为两步，终止
标签仍指向 tick 6。每根固定 35 个 belief：33 个单纯形顶点、均匀分布、
该根原历史 belief。未增加世界、重新编译 α、运行原 Actor 或训练梯度。

| 范围 | 实际检查及结果 |
|---|---|
| 完整源分片 | 9/9，包括 6 个有显式头部的空片；顺序、范围与完整节点分区均通过 |
| 全部已编译节点 | 1,029 个向量、33,957 个系数；67,914 个端点词逐项精确往返 |
| 原生执行的三个根 | 66 / 732 / 45 个动作向量，分为 5 / 15 / 5 个只读 owner |
| 实际 owner 执行 | 875 次原生调用，29,505 个向量点积，与独立 Fraction 四角参考逐输出字节相等 |
| 动作值 | 490/490 个完整动作区间包含源精确参考的 Q48 外向区间 |
| 动作选择 | 105/105 按原严格比较规则认证，0 个 unresolved |
| 实际区间宽度 | 最大向量宽 70 个 Q48 单位；最大动作宽 66 单位，约 `2.34479e-13` |
| owner 状态 | 25 个完整参数头均保持 generation 0 / epoch 0，0 个参数操作 |
| 冷重放 | 正式代码 lease 释放后，新进程重新打开 25 个数据库并重放两次；0 新原生调用、0 新点积、0 artifact-backend 读取 |

冷重放确实读取并核验持久 SQLite 身份、完整日志与完成记录。它不是零 I/O，
也不代表旧代码 lease 仍有执行权。原运行中的 3,552 次 artifact-backend
读取以及每次原生调用的留存成本均计入回执。

`qualification_owner_v1/PUBLIC_RESULT.json` 是完整私有执行回执的公开投影，
仅去除了本地 artifact handle，并绑定未改动私有原件的字节数与 SHA。
`INDEPENDENT_EVIDENCE_JOIN.json` 核对数学线独立审计、协议、数值宽度与本次
原生观察的对应关系；这一核对没有再做点积或模型执行。

## 实现与数值域

固定编译器来自 Hepta commit
`62649f3b05e84ef1309837de52958ca6df8fb923`，复用已冻结的 HIA worker、
backend、catalog、R2 持久 owner 和 borrowed-buffer lease 协议。
`REUSED_IMPLEMENTATION_SOURCES.json` 记录复用的生成器和 ABI 辅助源身份。

现有原生后端用整数和字节操作解释 binary64 **位型**，不调用浮点乘加。
系数端点的物理值是 `k / 2^48`，且 `-24*2^48 <= k <= 2^48`。
`abs(k) < 2^53` 让每个端点都可精确存入有限 binary64 权重词；本次实际
端点的最大整数位宽只有 49 位。适配器仍逐词检查整数解码与实际 binary64
有理数值两条相等关系，没有只凭“dyadic”推断精确性。

原 α 系数不能直接塞进旧 exact512 合同：导出系数的最大分母位宽为
11,051 位，生产者完整计算中的 Fraction 位宽更大。本包使用包含这些
精确系数的 Q48 端点表示。SHA 只绑定原件，不替代生产者逐系数包含检查。

HIA 用 24-bit 分解得到精确商与余数，再向外取整。33 个乘积累加不会溢出
int64，完整点积区间宽度严格小于合同的 `924 / 2^48` 上界。
`ARITHMETIC_AND_AUTHORITY.md` 给出范围、溢出界、定向取整和跨块 max 证明。

一次调用最多 64 个向量。描述符 912 B，权重最多 33,792 B，输出最多
1,440 B，全部在已有 65,536 B buffer 限制内。正式 admission 使用原有
10,000,000-step VM 上限，没有提高预算。

内核返回每个向量的上下界以及分别取得的最大上下界。二者可以由不同向量
达到。宿主只在**所有**完整分块返回后按同样运算合成动作区间。确定动作 a
需要 a 的下界严格大于所有更小索引动作的上界，并且不小于更大索引动作
的上界；否则保留 unresolved，不加 epsilon。

## 原生与 owner 资格

| 阶段 | 实际执行量 | 结果文件 |
|---|---:|---|
| 端点 codec | 5,412 个合成端点词、17 个畸形拒绝；0 native | `qualification_codec_v1/RESULT.json` |
| 直接 native 差分 | 75 次调用：24 个有效 case / 366 个向量，51 个原子拒绝 | `qualification_native_v1/RESULT.json` |
| 实际源表示检查 | 全 67,914 个端点词；0 native | `qualification_source_v1/RESULT.json` |
| 正式 admission | 同源 baseline/candidate 各 3 case，共 6 次 native；实际 64-vector、边界 64-vector、末词非法 | `qualification_owner_v1/PUBLIC_RESULT.json` |
| 实际只读观察 | 875 次 native / 29,505 个向量点积 | 同上 |

本包累计 **956 次 native 调用**。正式 admission 另计算 128 个实际来源向量
和 128 个合成向量；连同直接差分与实际观察，累计有效 native 向量点积为
30,127。原生执行量与宿主的端点参考计算分别记录，不把二者混为原模型
前向。原 Actor、原 teacher DP、新世界、训练梯度、原 E6 权重更新均为 0。

所有 native 拒绝路径在写入输出前验证完整输入。合成矩阵覆盖正负系数、
limb 进位、分别达到上下界的不同向量、首索引 tie、NaN、负零、非网格词、
错误形状、身份缺失以及最后一项非法；受保护输入与输出 canary 保持不变。

完整源的 6 个宿主拒绝例包括缺少空片、重复或重排分片、断裂范围和类型
混淆。owner 的 13 个拒绝例包括漏块、重块、乱序、部分查询、伪造 accepted
标志、绑定变化、参数写入、源内存变化、同 namespace 的另一个物理数据库、
不同 code lease，以及已持久化但未完成的 intent。它们均在新 native 调用
或 artifact-backend 读取之前拒绝。

正式 admission 与完整 owner 验收消耗 self CPU 70.5893 s、child CPU
214.2712 s、wall 285.1318 s。这包含编译器/worker、正式 VM、持久日志、
精确宿主参考与 cold replay 成本，不能解释成单独的原生算子微基准。
细分阶段的 CPU 和 wall 在各自原回执中保留。

## 持久观察协议

`chunk_owner.py` 为每块复用有限 F64 owner，附加固定坐标与内容身份，以及
数据库 UUID、namespace、物理路径、device/inode 检查。读到同样的字节或
使用同一 namespace，不足以冒充原 owner。该类的 stage/decide 入口均拒绝。

`composite_observer.py` 绑定完整源清单、全部 owner、control/profile、模型、
数据、belief、根/节点/动作范围与正式代码 lease。独占 intent 先于首调用
落盘；每次调用前后各写一条 fsync 日志。未知完成状态保留原 intent，不会
自动重试。完成记录只有在所有分块、全部参考值和未变化的 owner 头通过后
才发布。多进程冷重放需核对原 intent、事件顺序、日志 SHA、完成 SHA 和
全部持久身份。

这是**跨 25 个 owner 的完整只读观察**。可编辑的完整 generation/manifest
事务是另一项工程任务，需要独立实现全量候选身份、质量门、原子发布指针
和回滚；本包不声称已实现原子多 owner 参数提交。

## 科学边界与后续接口

本轮新 head 保留原 checkpoint-word 参数，但把每行转移/混淆概率精确归一化。
它与原 F64 teacher 的执行语义仍有单独的数值桥需要验证。33 维 belief 完整
输入、原 fee/reset/CallPut 控制与两步精确参考的正确性，不能代替全 177 世界
或新确认集上的端到端质量实验。

原 α 值已经包含当前与未来决策费用。native 不再扣一次 c，也不做 rho/A
变换。当前仅实际执行三个 depth-two 根；虽然全部已编译子节点端点均经过
表示检查，提前截断叶的有效 mask 和全时域执行尚属另一合同。后续非归一化
q 传播的区间可以宽于一个 Q48 单位，不能直接复用本轮 width<=1 ABI。

参数生成/拟合分数、数值正确性与模型质量是三个独立事实。生产 promotion
需绑定候选、完整控制 profile、数据与评价源码，并满足另外冻结的风险、
收益和调用成本门。本包的资格不会把拟合准确率或局部动作一致自动升级为
真实模型质量改善。

## 工件与复现

`PUBLISH_MANIFEST_MAXAFFINE_V1.json` 是唯一发布 allowlist。私有 α 权重、belief、每查询
值、SQLite、worker 状态、artifact handles、native 二进制及原模型不入 Git。
发布的是源码、生成 HIA、协议与脱敏聚合回执。

在具备对应授权私有输入及固定编译器源码时，顺序为：

1. `qualify_endpoint_codec.py`：独立合成表示检查。
2. `qualify_dot_native.py`：直接 native/Fraction 与原子拒绝资格。
3. `prepare_source.py`：核完整源并编码实际端点，不编译新 α。
4. `qualify_owner.py`：正式 admission、25 个只读 owner、完整观察、release 与冷重放。

所有资格输出使用新的独占目录。已存在或未知的 intent 需核查原记录，不得
删除后重跑来制造完成；复现是另一次有成本的明确执行。
