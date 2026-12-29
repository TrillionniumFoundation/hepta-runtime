# P641 原权重字编辑经真实 Rust authority 路由：结果

## 结论

固定 P641 研究域的实际 Rust MCP / socket authority 闭环已经通过。一次原事务包含两次 owned 原生调用：修改原 E6 的 147 个 F64 编码词，物化完整候选 checkpoint，按完整候选身份绑定此前原 Python Actor 的 REJECT 结果，再以真实前向输出作为 inverse 输入，恢复完整 34,592 B network，并写出逐字等于原始 172,222 B gzip 的 `RESTORED.private.json.gz`。不可变候选文件保留为证据；没有采用或修改生产模型。

这解决的是固定候选的工程事务路径。原生 kernel 执行的是 `u64` 权重编码词替换，F64 半径检验、gzip 物化和旧科学结果绑定在宿主完成。没有新增 F64 神经前向、原 Actor 评价、训练或搜索，也没有模型质量提升结论。固定科学对象仍是此前被拒绝的 `direct_l2_a0.5`，learned 与 independent 两法都存在 risk / calls 门失败。

## 独立核验

实际作业 `1a2b2918766-d253-2fbd4` 与修正后只读审计 `1a2b298a849-d253-2fcd9` 都有 succeeded / exit 0 / complete / durable / terminal publication confirmed 的原终态。

| 核验对象 | 结果 |
|---|---|
| 原 Rust session | `ws_27db5444164b1ce8a26e55d4` |
| 已登记 owner / slot | `p641/e044-rust-v1`，generation 1 |
| 实际 owned 调用 | `native/forward`、`native/inverse`，各一次、均 complete |
| 原 checkpoint | 172,222 B，SHA `da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d` |
| 实际完整候选 | 162,022 B，SHA `aceda1cc5d8e85126374beba5f3684babda4ba3c10151e51eb9a104990dc8408` |
| 完整 network 恢复 | 34,592 B，SHA `046e8f3119ff8767c9348bd660b908f6c487569c3c79b0ddda1e7905e5cb5689` |
| 编辑 / 保护区 | 147 个 w2 / b2 词改变；4,177 个其余网络词及所有非 network 字段保持 |
| inverse 输入 | 两个实际 owned request / receipt / issued buffer 逐项绑定，inverse 消费真实前向输出 |
| 生命周期 | owner closed 1、lease released 1、active lease 0、pending call 0 |
| 重放 | 冷 controller 使用原 client；同 key 异内容拒绝；额外 native 0 |
| 完整审计 | 71 个 artifact 的字节、metadata、content key，23 个 MCP exchanges |
| 原数据库行 | 11 张原表的全部旧行保持；原 requests 11、costs 13、execution_budgets 1、slots 1 均不增不改 |
| 只读审计稳定性 | 完整 DB / WAL / SHM 前后字节摘要一致；未声明 inode 身份不变 |

实际完整候选与旧科学对象保持全文件 SHA 相等，没有把残差模拟或不同模型替代为“原权重写回”。gzip 的跨 Python OS header 归一化也保留原始 / 固定 header、容器 SHA 和完整解压字节相等证据。

## 两个明确失败均保留

### q1 真实执行的抽取依赖错误

原作业 `1a2b27f605d-d253-2f9df` 在完成 **2 Core + 2 native admission** 后，以 `NameError: OWNERS` 明确失败。原因是从固定旧源抽取 `official_snapshot` AST 定义时漏掉了 `OWNERS` / `LEASES` / `CALLS` 三个模块常量。首次 snapshot 早于任何 Rust MCP、open intent、owner 或 lease。

独立只读作业 `1a2b283f93e-d253-2fa5c` 证实 0 owner / lease / owned call，原 effect 路径不存在，所有 HIA requests completed，DB 完整前像稳定。全部八个抽取定义的递归 globals 闭包及七组显式 fake 功能资格完成后，q2 才复用原 service、image、artifact、metadata 和 generation；没有重编译或重做准入。原 q1 源、协议、失败和准入回执都没有覆盖。

### 首次只读审计的新增 artifact 预期错误

原审计 `1a2b291e1b6-d253-2fbe4` 在“新增 artifact 仅允许 invocation-buffer”的断言上明确失败。这没有触发事务重跑。

官方 `HIAAgentService.__init__` 默认 `artifact_roots=()`。q1 准入构造时显式传了研究输出 root；冻结 worker factory 打开原 service 时使用默认空 roots。因此 `_profiles` 除四个实际 invocation-buffer 外，还发行了 **一个零 roots artifact profile，以及一个引用该 profile 的 discovery manifest**。它们是 service-open 的发现资料，不是额外 native 执行或评价回执。

ROG 官方源码 257,641 B、SHA `27f1983bbd0ca7dbc440f521ccce87a89ef3d630c8eedbd277cd4f64e5b76b9a` 与本地同文件逐字相等。修正审计没有一般性放行 profile / discovery，而是同时要求：

- 新 profile 的所有字段严格等于原 profile 只将 `path_root_count` 设为 0、`path_roots_sha256` 设为 `digest([])` 后的规范字节。
- 新 manifest 的完整 17,839 B 必须严格等于原 manifest 只修改 `profiles.artifact.sha256` 和 `profile_manifests.artifact` 后的规范字节。
- 新增 artifact 集合必须恰为从两个原 owned receipts 得到的四个实际 buffer IDs，加上这两个固定发行 ID / SHA / content key；metadata 也严格检查。
- 全部原表旧行保持；只允许 artifacts 65→71、profiles 9→10、leases 0→1，其他原表数量不变；新表仅为原 owned owner / lease / call 三表。

独立 `AUDIT_V2` 全部通过，旧审计源和失败 stderr 仍保留。不能把此次修正描述为质量门放宽。

## 资源与累计成本

| 阶段 | Core | native admission | owned native | 已报告 wall |
|---|---:|---:|---:|---:|
| q1 明确失败 | 2 | 2 | 0 | 85.795775 s |
| q2 实际成功 | 0 | 0 | 2 | 6.471381 s |
| 首次失败只读审计 | 0 | 0 | 0 | 未单独测量 |
| 修正只读审计 | 0 | 0 | 0 | 1.396400 s |
| 本次累计 | 2 | 2 | 2 | 不把缺失测量当作 0 |

因此本次累计 **4 次 native**，没有为修复资格脚本重做准入或真实事务。q1 / q2 的 coordinator CPU 分别为 26.808701 / 0.390017 秒；直接子进程 user / system 字段在 `COST_AND_FAILURES.json`。这些字段不是全进程树 CPU 或峰值内存。旧科学候选拟合、选模与评价成本不在本次事务 wall 内，不能据 6.47 秒声称完整方法比训练便宜。

worker 实际 cgroup 回读为 CPU `100000 100000`、memory 1 GiB、nice 10，解释器 `/usr/bin/python3 -I -S` 和新 entry / package SHA 均绑定。外层 CPUQuota 100%、MemoryMax 1 GiB、nice 19，timeout 300 秒，内部 alarm 240 秒。各自限制不构成进程树总峰值承诺。

本轮先检查官方 Colab / Kaggle 的三个 CPU 账号各一次，六个候选均不 ready，才使用已授权 ROG 原 binary / dependencies；无依赖安装或大仓重编译。

## 集成和证据范围

PR734 的四文件兼容性合并已由父代理通过双父 merge 保留 main 和 WSP 规则；本次 13 个 production worker modules 与已发表 P641 资格源逐字一致。q2 的更改是有限资格恢复和严格只读审计，不是新增通用任意 checkpoint 编辑能力。CI 状态和后续科学实验由父代理独立跟踪，本报告不替它们宣称完成。

公开结果保留两次失败、两份审计源及 diff、实际 stdout、原终态、成本、派生来源与范围。私有证据层收纳完整 checkpoint、原数据库前像 / 最终数据库、issued buffers、MCP 与 owner journals、传输 payload、依赖和源闭包。大 Rust binary 使用此前已保存 Library 原证据中的同 SHA 成员作为依赖，避免重复近十余 MB 的已有压缩数据。
