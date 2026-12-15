# CB85 原始输入捕获：字节暂存与复用审查

## 已完成的源审查

恢复了原 manifest 170676aead820a16d2c7382ce7dd0d05cfbdebb9 和源包 6f0a0f5fc56af2e9f6691a27a5db352cb5476e24；22 个文件的逐件 bytes/SHA256 全部与 manifest 相同，合计 130,934 B。源包本身 141,373 B，SHA256 为 123e8565e917c7a5998145d0528958667ed3415d318daaf5fc11d43c52985501。原科学代码、限制、输入 pin、请求和失败处理均保持原字节。

本次只新增一个有限的字节暂存程序和审核说明。没有向 H 发送任何执行或上传请求，没有导入科学源，没有生成世界或 seed，没有创建候选、训练或计算 DP。以下流程由 root 审核、发布后单独执行；本文不把源审查表述成运行成功。

在已知 runtime head 7513569d9f9bf0295db41b8a36a17be828cae40c 对精确目标目录进行了唯一一次 GitHub contents 查询，返回 404。没有据此声称所有未挂 ref 的旧 blob 都不存在，也没有搜索其他实验或宽泛扫描。原 scientific source bundle 保持明确的 immutable 身份。

## 暂存内容与路径映射

carrier 直接采用原 source-part 的完整字节，没有再编码其 JSON 内容。上传必须以 expected_version=absent 创建新文件，禁止覆盖。暂存程序先核验解释器及 carrier，再对 11 个 Python 文本只作 ast.parse、对 10 个 JSON 文本作严格解析，并验证原 seal、完整成员集合、请求及输入路径。它不 import、compile 或 exec 这 11 个科学模块。

原 H 请求指向远端 control/REQUEST.json，而包内名称为 control_v1/REQUEST.json。暂存仅映射这两个控制文件的目录：

| 原源包成员 | 新建远端相对路径 |
|---|---|
| control_v1/REQUEST.json | control/REQUEST.json |
| control_v1/H_REQUEST_PENDING_GO.json | control/H_REQUEST_PENDING_GO.json |
| source_v1 下的 19 个成员 | 相同路径 |
| preparation/PREPARATION_STATUS.json | 相同路径 |

所有文件内容保持完全相同。源目录仍严格只有 18 个 seal 引用成员加 SOURCE_SEAL.json。暂存使用 create-only 根目录、exclusive-create 文件、逐文件及目录 fsync，并对全部 22 个目标文件进行整件回读 SHA 核验。成功只写 STAGED.json；capture_attempt_v1 和其 evidence 目录必须仍不存在。原科学 owner 才能在另外一次明确的科学请求中创建它们。

## 字节暂存程序复用范围

暂存骨架来源于 axis/subsets 独立聚合的 control_v1/stage_only.py，源 part 4717ac4e337226aa5bd38938dd7d41b548ea1793。该旧 stage 为 3,952 B，SHA256 为 1d76f4dfc5d116ee0379a6f06a3eae7513b264fe61ff29f7c6ca4503cb264b0c。

need、ident、sync、put、dump 五个函数逐函数字节相同；每个函数的身份写入 STATIC_PREPARATION.json。parse 增加了非有限 JSON 常量拒绝；新增 read_exact 用 O_NOFOLLOW、固定尺寸、分块 SHA 和读前/读后/路径身份检查完成稳定读。本次 main 只负责原22文件的映射、AST/JSON 解析、严格成员核验与 create-only 写入。这些是新的工程源，不借用旧任务成功状态宣称其已执行。

暂存绑定既有 ROG CPython 3.12.16：21,233,840 B，SHA256 869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff；不分配新的计算提供方，不安装依赖，不修改系统包。限额为 CPU0、100% CPUQuota、256 MiB AS/MemoryMax、CPU 软/硬 5/6 秒、10 秒 alarm、15 秒外层 H timeout、单文件 1 MiB、磁盘准入 32 MiB。暂存没有子进程，因此不存在“暂存子进程已 reaped”的运行主张。

## 科学源的精确复用证据

另从已知原 Git 身份读取并逐字节核对以下源，所有核对通过：

| 原科学模块 | 复用结论 |
|---|---|
| actor_tap.py | 与 blob dcef6dbbb33377982aaffc3f8f06792f41a9004d 完全相同；7,246 B |
| audit_common.py | 与 axis_union_actual_validation_v1/source_v1 原文件完全相同；8,263 B |
| audit_view.py | 与原文件完全相同；5,209 B |
| runtime_binding.py | 与原文件完全相同；1,760 B |
| numeric_profile.py 的 numeric_profile | 与原 actor.py 中函数文本逐字相同 |

原 axis 文件在 commit 12fea7af73fe723edfeab81f2c66421c70c2b65f 读取。其 actor.py 为 8,333 B、SHA256 abec493571296b8a3e50b9a2570f0f57c53d4bacc86dafd08361309a1ea69822。完整来源和原 SHA 已保留在原 SOURCE_REFERENCES.json；本报告不修改该文件。

CB85 owner.py 是原单子进程 owner 的任务适配，不是逐字复制。OWNER_SOURCE_DIFF.json 保存完整逐行差异。改动集中于 CAPTURE_A_ONLY 请求、run_capture 入口、56/2/60 秒预算、固定成功状态和账本字段；Popen 只出现一次、start_new_session=True、超时 killpg、wait/reap 和失败部分留存仍保留。没有在本包中新增第二个 owner 或任何科学重试。

## 一次原前向的输入与 H49 门

原 represent 包装器每次先调用原 bound method 一次，复制 pub43、mass33、bank9 的 binary64 原词供记录，随后返回同一 tuple 和数组对象。它不创建替代前向输入，不执行第二次 represent，不添加隐藏层或头的额外矩阵乘法。actor_tap 仅给原 W2 所使用的 tanh ndarray 加别名并追加返回字段；删除两个记录节点必须恢复原 Actor AST。

原科学请求在首次 predict 前核验全部 132 个输入角色、33,402,204 B。随后最多各 15,066 次原 predict 与原 represent，按原世界和状态顺序保存 1,280,610 个 x85 词、10,244,880 B。以下原门均不改变：

- 每行六个 score、belief、logit 的逐词一致与 first-legal-index action 一致。
- 原 mask、state order、完整 score/action hash 一致。
- 捕获的 mass/bank 等于同一次 predict 返回的原词，并匹配历史实际保留的世界级 representation SHA。
- 同次隐藏层48词加常数1形成的 H49，必须匹配全部 738,234 个已有词和32个完整文件摘要。
- 4,324 个网络词、完整 parent canonical 身份、执行前后实际 NumPy/BLAS/线程/affinity profile 保持相同。

这些条件有助于区分“输出碰巧相同”和“此次输入对应的保留 H 确实相同”。原记录没有保留旧 x85，不能从 H49 或摘要推断它已经存在；本次是新的实际输入捕获。任一跨环境逐词门失败就保留 partial 和最后比较上下文，不调整容差、不换 key 再跑。

## 单子进程的实际结束条件

原科学子进程限制为 512 MiB AS、45 CPU 秒、40 秒科学截止、55 秒 alarm。owner 在自起始时间 56 秒内等待，超时仅终止自己创建的新进程组并在 2 秒内 reap；外层 H 超时 60 秒。退出0后 owner 还核验 COMPLETE 与 RESULTS 的身份和唯一成功状态。source review 只确认这些控制逻辑和配置存在，不能提前报告一次实际 child 已被 reap。

root 应从同一个 idempotency key 获取实际权威终态；成功必须同时具有 H exit0、OWNER_RESULT.status=CHILD_SUCCEEDED、reaped=true、COMPLETE/RESULTS 身份匹配及全部原字门通过。任何 failed/unknown 保留原件，不产生新科学尝试。子进程中断后世界前缀仍为 PARTIAL，不能并入完整32世界数据。

本次30项实际检查是 JavaScript 中的文本及身份核对；没有将它们写成 Python AST 执行、资格实验、候选收益或20小时任务完成。原科学源的18项 seal引用与原请求均未改变。
