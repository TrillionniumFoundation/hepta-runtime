# HIA 参数后端与宿主持久恢复层的实际集成

本组件把已经冻结的 HIA 147-F64 参数写入核心接入原有 `failure_recovery_v1` 恢复层。**四组生命周期资格、五个具体用例全部通过**。正常路径已实际完成 HIA 正写、真实质量门返回 30、HIA 逆写和完整父工件发布。另两条已发布路径通过宿主快照恢复；两个无效补丁在发布前被原生内核拒绝。

原有 Rust 后端、原 13 项恢复资格、原 HIA 内存内核及其 510 项资格均保持冻结。本轮没有重新构建 ELF，没有重复旧资格，没有训练、模型前向、PMF 重算或生产写入。

## 责任与接口

新 `hia_backend.py` 直接使用已有 `NativeParameterTransaction` 和 `NativeQualityGate`，并调用未经修改的 `RecoveryStore.candidate_trial`。宿主恢复源码的 SHA-256 仍是：

`22933aded875c129c404896233b7b33042e9a5aa66d0fd83fd0c4ecc9a001d8e`。

| 操作 | 执行主体 | 本轮实际行为 |
|---|---|---|
| 两遍校验及 147-F64 参数正写 | 固定 HIA 机器码 | 操作受控内存副本；成功后逐字核对完整候选 |
| 数值拒绝门 | 固定 HIA 机器码 | 对保留的六个精确 u64 参数字返回 mask 30 |
| 参数逆写 | 同一 HIA 参数核心 | 交换 expected/replacement，输出完整父工件 |
| 文件锁、只读快照、事务 ID 和 journal | 原有宿主 RecoveryStore | 使用已冻结协议与源码 |
| 活动文件替换、文件和目录 fsync、完整读回 | 宿主 RecoveryStore | 发布 HIA 产生且经过身份核对的字节 |
| 受控异常及进程死亡后的恢复 | 宿主 RecoveryStore | 由完整摘要验证过的父快照恢复 |

HIA 参数核心并不解析 safetensors，不拥有文件锁或持久日志。宿主绑定真实 typed 布局并管理文件生命周期。**整个文件事务不称为纯 HIA 事务。**

参数 ELF 保持已有借用字节 ABI：

```c
uint64_t wsp_f64_147_transaction(
    void *artifact, uint64_t artifact_len,
    const void *expected, uint64_t expected_len,
    const void *replacement, uint64_t replacement_len);
```

返回值高 32 位为 ABI 状态，低 32 位为 Core 状态。精确输入长度是 1,656 / 1,176 / 1,176 字节。本轮 native 状态为成功 0、expected 不匹配 2、非有限替换值 3。底层完整 ABI 及 510 用例证据见同级 `hia_parameter_transaction_v1`，本组件只补充新的持久生命周期资格。

## 实际工件和两套 HIA 身份

这两个 1,656 字节 typed 工件来自实际 E6 父 checkpoint 和 Direct 候选的 head147 投影。前 480 字节头相同，随后是 1,176 字节 F64 张量。147 个坐标中 87 个词变化，累计 606 个字节变化。它们不是完整神经网络 checkpoint。

| 绑定对象 | SHA-256 |
|---|---|
| 父 typed 工件 | `06963666c48236b351659a94a2ca68d57a7beb044a61b45ac0f3687210f1b951` |
| 候选 typed 工件 | `5148de5ad9a89ffa63f97207006ff05f1b8990faa959dddc2d5623b5ed0587c1` |
| HIA 参数 ELF | `3507d518815d36aaab6ef3b9665a90a726b9d5ed0d41040dac27bcab1b1081fb` |
| HIA 参数 Core | `13cab928b75a7a781cbc9e30c9151b9c9cd82f7420b2559722836ea2942381c1` |
| HIA 质量 ELF | `0ec33c255385152f08616d2304df9da89e7ce7ba9aae1aecccd69554ddcfee8c` |
| HIA 质量 Core | `635d4327a5ebce256502519c0f7d5d470cd270ad58023fd3778f6d7f88d3ff4a` |
| 保留的质量门输入 | `85a0d4ffd8bd53d4e31d0905315906e5c433db9954be52d2dd926d50e81d5c1b` |

两个 ELF 均验证完整 SHA 后，通过 Linux sealed memfd 加载。参数调用器逐字节检查只读 expected/replacement 缓冲区未变。对于缺少符号名的 CPython 构建，适配器补齐既有 Linux UAPI seal 常量名称，仍使用实际内核 seal 检查；没有弱化加载约束。

质量门输入来自已保留的 `learned/direct/e6/pooled` 数值诊断。其 scope 参数为 2，`external_statistical_validity_verified=false`。本轮不把这个 scope 或返回值转换为新的独立统计证据，更不授予采用或部署权限。

## 四组新资格

| 组 | 实际执行与断言 | 新参数调用 | 新质量调用 |
|---|---|---:|---:|
| 正常 HIA 拒绝 | HIA 产生完整候选；宿主发布；真实质量门返回 30；HIA 逆写；宿主验证并发布全部父字节 | 2 | 1 |
| 发布后受控异常 | HIA 候选已发布，journal 已是 published；抛出受控异常；原异常保留，finally 通过宿主快照恢复 | 1 | 0 |
| 发布窗口 SIGKILL | 自建子进程完成 HIA 正写；候选已活动、journal 仍 prepared 时实际 SIGKILL；新进程仅凭事务目录恢复 | 1 | 0 |
| 发布前无效补丁 | 分别在第 146 坐标注入 expected 不匹配和 qNaN 替换；实际返回 2 和 3；无 prepared journal 或快照 | 2 | 0 |
| 合计 | 5 个具体用例、全部通过 | 6 | 1 |

三条候选实际发布路径都恢复了全部 1,656 字节和 147 个 F64 词。正常路径的恢复记录明确为 `provided_exact_parent`，来源是实际 HIA 逆写；两条异常路径明确为 `host_snapshot`。正常上下文退出后的幂等清理记录为 `already_parent`，不会抹去前面的原始恢复事件。

两个无效补丁都未创建事务日志、事件历史或父/候选快照，活动父工件的字节、inode、mtime 和大小均未变。两条失败均由实际 HIA 返回值触发，未以 Python 条件替代内核校验。此前已完成的所有坐标、边界、NaN、借用 ABI 和旧 13 项恢复测试没有在本轮重复执行。

SIGKILL 只作用于本轮 `Popen` 创建的试验子进程，观察到退出码 -9。恢复子进程只接收私有事务目录，不接收原模型、typed 输入或 ELF 路径，也不调用 HIA。其恢复来源是进程死亡前已经 fsync 的 prepared journal 和 0400 父快照。

## 事务归属与可核对证据

每次实际 HIA 调用产生不可覆盖的、文件与目录均已同步的私有调用收据，保留全部六个 ABI 参数字、返回状态、输入输出完整摘要和适配器 invocation ID。参数内存地址仅在私有证据中保存。

正写收据先于候选准备和发布完成。原 RecoveryStore 生成本次事务 ID；候选活动且 journal 仍 prepared 时，适配器持久化绑定收据，将该 ID、invocation ID、正写收据、父/候选快照及两个 ELF 身份绑定。受控 SIGKILL 点在这个绑定之后。恢复协议本身不依赖这个附加审计绑定，因此附加收据不是恢复正确性的替代条件。

资格最后核对：事件中的事务 ID、最终日志 ID、HIA 绑定 ID 一致；绑定的正写收据完整摘要匹配；该收据实际输出摘要等于 journal 登记的候选摘要。所有输入文件和六个实际执行源文件在执行前后保持相同摘要。

这沿用了原恢复层的本次事务所有权判断：新 trial 不会在准备失败时擅自清理其他 pending 事务。本轮没有更改这段逻辑，也没有再次重复其旧资格。

## 成本

| 测量范围 | CPU 秒 | wall 秒 |
|---|---:|---:|
| 完整新资格进程，含导入和已等待的 crash/recovery 子进程 | 0.230791 | 0.264927157 |
| harness main，含已等待子进程，排除 harness 自身导入 | 0.152038610 | 0.152967010 |
| harness main 自身 | 0.014065610 | — |
| harness 已等待子进程 | 0.137973000 | — |

完整进程 user CPU 为 0.153432 秒、system CPU 为 0.077359 秒，峰值 RSS 为 15,104 KiB。外层进程退出码 0，未触发超时终止，stderr 为空。测量环境为 Linux x86_64、CPython 3.12.16、内核 6.18.64。

这些是本轮小工件生命周期资格的成本，排除旧内核构建、既有 510/13 用例和先前模型实验。不能据此推算整模型训练节省或磁盘/网络持久系统的性能。

## 复现

需要获得授权私有包中的五个固定输入：父/候选 typed 工件、两个 SHA 匹配的 ELF 和原质量观察。使用一个新的、当前用户拥有的隔离输出位置：

```bash
python3 run_with_cost.py \
  --inputs "$AUTHORIZED_INPUTS" \
  --out "$NEW_ISOLATED_RUN" \
  --receipt "$NEW_PROCESS_COST"
```

输入文件名及全部摘要在 `FROZEN_DEPENDENCIES.json`。源文件和协议身份在 `observed/PROTOCOL.public.json`；完整五用例结果在 `observed/RESULT.public.json`；完整进程计时在 `observed/PROCESS_COST.public.json`。公共组件没有二进制或权重原文；私有包保留执行所需两个 ELF、工件、Core 来源、全部实际 journal、快照、活动文件和调用收据。

## 已证范围

- 本轮闭合的是固定 HIA 内存后端与既有宿主持久层之间的实际调用和生命周期集成，不是新的模型质量实验。
- 文件锁仍是 Linux 合作写者 flock；没有承诺对不遵守锁的进程实现通用线性化 CAS。
- 已实际测试 fsync 路径及受控进程 SIGKILL。没有把这等同于断电、磁盘掉线、文件系统损坏、网络文件系统或执行环境消失的资格。
- 只读快照是组件内约束；同 owner 绕过组件修改文件的威胁及拒绝覆盖边界见原恢复资格。
- 参数 Core 的新独立机器精化证明仍未获得；借用缓冲区存活与无并发变更仍是宿主前提。复用机器码与新生命周期用例不消除这些前提。
- 没有生产安装、服务修改、自动模型采用或提交 API。此前总体质量失败保持失败。
