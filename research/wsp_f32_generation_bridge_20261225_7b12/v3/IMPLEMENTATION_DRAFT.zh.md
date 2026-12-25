# 六张量桥的实现合同草案

本文件记录执行前实现及待独审的有限资格合同。新的 HIA/Torch 过程尚未启动，候选均未发布。原 DESIGN、此前 29+4 调用和其旧数据库保持原样；本文不补写旧回执。

## 实际输入与角色

当前容器为 `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`，9988 字节，原 header 为 472 字节，payload 为 2379 个 F32 词。预算参考为另一份 `52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73`，9572 字节；它不是本次事务回滚父容器。

Pocket 已完成拟合且封存了两份唯一候选。原预算候选 SHA 为 `d2487fae0964e310679f22e33a71f9a48f2fb888e38a2526a4203220ea23b119`；研究预算候选 SHA 为 `0a07b3305b10009123e802821fc6997b7294dccd7142879b305897691352462a`。各自在自己的预算域内与其匹配 PGD64 输出逐字相同。本桥没有重复拟合。

只读输入核验确认两候选均保持原完整 header，仅改变 Scorer3.A 的 768 个词，payload 词区间 `[1610,2378)`。其余五张量及全部容器字节不变。原 ROCm 已完成 144 次头评价，报告 SHA 为 `59e13b2995d7310b5abe40e4718b5314627644d147c917d9df33f87c526ced2d`。两候选 PRICE 都仍为 1/32、ACT 都为 20/40、修复数为零，行为门均拒绝。原预算候选通过原 machine/exact 范数；研究预算候选不通过原范数。CE 下降不改变判定。本桥没有重做原头评价。

## 实现分层

| 源码 | 责任 | 明确不授予的能力 |
| --- | --- | --- |
| snapshot_contract.py | 完整 safetensors 六键、F32/shape、连续无重叠 offset、有限词、原 header 和全部允许词支持；构造正/逆 P321，核完整输出 | 不执行模型、不做效果或预算判定 |
| owned_patch_bridge.py | 原封 4c 的正式 source/Core/adoption/OwnedSlotLeases；实际输出串接逆补丁，原键终态重放，pending 保留 | 不继承旧 DB 权限、不改 MCP 安装、不把补丁成功当质量接受 |
| fresh_head_loader.py | 新建未发布 head、全 14 参数/4 mask/3 预算参考、eval/no-grad/autocast/线程/device；六目标存储排他后拷贝并同步 | 不向 current 拷贝，不用原地逆拷贝模拟事务，不调用 head 或 encoder forward |
| generation_journal.py | 在同一原 Runtime SQLite 中增加本域表；完整快照单 HEAD 发布、epoch ticket、失败 fence 和直接批准父版本的新世代恢复 | Python/SQLite 协调不是 HIA 原生；不发订单、不改训练器、不授予生产权限 |
| quality_receipt.py | 固定原 144 次报告、原环境、源/AST、六因子/八 base/四 mask/三预算参考，并按原计数规则投影拒绝 | 不重算样本，不让 caller 的布尔值成为质量权限，本 revision 仅允许两实际拒绝 |

源通过语法检查还不等于运行资格。未来资格必须分别报告 admission/workload、owned patch、装载 copy、协调故障和已有科学评价，不能合并成一个含糊的“原生成功次数”。

## 原生代码身份与持久原点

新源闭包为 Hepta `4c1b7b8775acbbf4d68b36a42a313bb3a362e7a3` 的原 324 个 Python 文件，5,355,156 字节，加运行时实际要求的 198 件非 Python 资源，共 522 件、31,390,439 字节。201 件所需资源中三件已在 Python 集合。313 件 Python 复用相同原字，仅补齐 11 件差异或缺件；资源逐 SHA 和 Git blob 验证，且固定 62649→4c 比较中没有这些资源变化。共享 62649 与 live 安装均未改。

新 launcher 必须用 `exist_ok=False` 新建私有根目录。在首次公开工具请求及 context/native artifact 前，`initialize_native_origin` 于原 SQLite 留下完整物理目录/DB inode、源协议、522 文件摘要和新 slot 身份。原服务构造器先保存固定 profile/discovery 工件，只有这两类构造器工件允许预先存在；已有 context/request/slot/lease/其他工件或原 owner 均拒绝建立新原点。复制数据库的物理原点不匹配，不能通过更换 owner 名取得旧 slot 权限。

新 slot 名是 `wsp-f32-six-generation-20261225-7b12-v1/patch-operator`。代码 owner 名由固定前缀与完整 session binding 的 SHA 导出，绑定 physical origin、该 slot 的正式 adoption、精确 P321 源/Core、完整 parent/candidate/支持、load profile、质量合同和本桥源身份。旧 33 调用的 DB/ELF 只是证据，既不复制也不导入执行。

Core 的 `input_sha256` 是保存的 canonical Core 身份，不是原 HIA 文本 SHA。桥通过未修改的源 assembler 重建同一 Core 字节并与保留 Core 比较，再核原 verification/adoption 记录；不会错把不同层的 SHA 当相等。每次 guard 的源读取、哈希和 Core 重组装均计数计时，并包含于总宿主成本；它们不是新的 native 调用。

每个候选只允许已冻结的 forward、inverse 和 stale_forward 三种操作。逆向与旧前像拒绝消费实际保留的 native forward 结果。旧 pending/已 acquire 而无 terminal call 的键只观察，不自动派发。terminal replay 读原 Owned API 结果，新增 native 计数为 0；读取、解析和完整性检查仍有宿主成本。

## 装载与发布分层

LoadProfile 绑定原 factory/source/AST、八个 base 参数、三个实际 F32 `parent_effective` 参考、当前与预算 anchor 的不同身份、原 no-op 回执以及固定数值配置。每个模块 eval 状态、两个 GELU 的 `approximate='none'`、所有参数的 F32/设备/no-grad、四个 int64 mask 和两个 autocast 开关都主动检查。原 no-op 未单列的 autocast 观察不会被补写为历史事实；关闭 autocast 是新明确前置条件。

fresh factory 不接受 current 作为构造输入。每个候选目标的整段 storage 与另外五目标、全部 current 参数/buffer/reference 及候选 base/buffer/reference 均不能重叠。源值先独立准备，六次 copy 的 intent 先持久化；copy 返回与 GPU 同步完成分开记录。全部字节/配置再次核验之后才返回候选对象。copy2 抛错时 current 没有成为任何 copy 目标，未发布实例被丢弃。若设备错误让 current 无法复核，记录 unknown 并要求 owner fence，不能声称“已确认未变”。

住留 registry 只有临时私有对象，没有发布权。原 Runtime SQLite 的完整 generation HEAD 是唯一发布点；每个版本都保留完整六张量 safetensors、load receipt、worker/profile 身份和质量证据。stage 保留的 generation/epoch 不复用。旧 reader 可在同一 generation/epoch 上完成；提交或 fence 后，ticket 的 consume 和结果交付检查均拒绝旧 epoch。冷进程没有原 registry session，只能看历史，不能把历史 worker token 当新执行权限。

## 科学门的边界

本桥消费 trusted controller 在运行前冻结的完整原科学回执及其判定；不是让 Agent 任意传 `accepted=true`。质量合同把实际 current、candidate、独立预算 anchor、完整证据 SHA、原数值环境、评价源闭包及有限开发范围一起固定。`quality_receipt.py` 核对原报告的 21 个状态张量与新 LoadProfile。另存的原质量环境为 555 字节、SHA `52937e5ba2be5fab7892a8182e40117469576469662b6ebaed082c23123215b9`，实际记录两个 autocast=false。其数学/ROCm 判定来自 Pocket 的同信息对照和原头评价；本桥不重跑 72 个样本，也不声称证据消费产生了新的质量评价。

两份实际候选均未通过，真实分支只做准备、装载故障丢弃及拒绝。研究预算和原预算保持两个不同合同；本轮不做正质量 publish，也不做已发布后 rollback。保留方法源码并不等于这些路径完成运行资格。

## 本轮有限菜单与成本

预定 12 次 native 函数调用：正式原 Core baseline/candidate 各三个实际 payload case，共六次；两实际候选各三个 owned forward/inverse/stale，再六次。另有六次 VM 函数调用、一个 emit 和六个正式 future lease。保留旧 29+4，不重复它们。使用 64 KiB 外部 buffer、原 VM 步数限制，不提高限制。

初始 current 是一个新隔离实例；另有三次候选 fresh factory：原预算 copy2 故障丢弃、原预算完整装载、研究预算完整装载。候选目标 copy 共 14 次尝试、13 次返回；初始 current 六次安装另列。原 factory 的随机初始化照实发生，随后被覆盖或核验，不写成“整个程序零随机调用”。零新增 scientific draw、forward、encoder、gradient、拟合、DP 或样本标签。

完整菜单还含八个结构拒绝、真实 false 质量消费、caller true/改变报告拒绝、原键重放、准备期间旧 reader、独立 fixture fence、同物理 DB 历史重开、新 registry 旧 token 拒绝和复制 DB 原点拒绝，共预定 44 项显式检查。相同阶段键返回历史标记和新增 native=0，旧 body 仍保留原 effect 记录，不改写为零。原生逆补丁只恢复隔离完整容器，不冒称对发布模型做了 live rollback。

本轮的历史重开在同一 OS 进程内使用新服务和新 registry，不冒称另一进程的冷恢复资格。正质量发布和发布后恢复没有实际执行；这两个方法仍是明确开放的资格路径。

源与 intent 先存 Library，独立审后只派发一次。控制层 120 秒、单核、nice19、3 GiB；源展开 20 秒，宿主含展开 CPU 59/60 秒，driver 89 秒；正式 context 30 秒，native 5 秒，child 地址空间 512 MiB。VM 的 `ceil(remaining/1000)` 最高 30 秒，低于继承 hard60，过期在原 runner 中不派发。宿主 CPU、child CPU、原生函数成本、wall、传输和外层控制成本分列；超时、硬终止、未保存回执保留未知范围，不推定零调用。

## 恢复范围

本版本的发布后恢复先留下原失败触发并推进 fence epoch，再从完整已批准直接父容器创建另一个新实例，最后以更大的 generation/epoch 一次提交 HEAD。它不是把未发布候选拒绝叫作 live rollback，也不是把预算 anchor 52adec 装作 current 父版本。旧 candidate 和每个失败阶段保留。

恢复限于该本域直接父版本、可读取且未被设备故障污染的住留 current，以及完整父字节/源/profile 可核的情况。无法复核的 GPU、任意祖先恢复或已交付裸对象召回都不在资格范围；这些场景保持 fenced/unknown。实际生产 reader/dispatcher 仍需要原 Runtime 工具接合，本源不冒充已安装 MCP 功能。
