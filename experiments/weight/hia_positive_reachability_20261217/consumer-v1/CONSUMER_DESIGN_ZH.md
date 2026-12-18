# 原生 cohort support consumer：源码待构建

## 实际新增的调用路径

本次新增真正的 Rust MCP 方法 `weight_cohort_reachability`，绑定原有 immutable cohort owner 的 `evaluation_subject`，在 native 调用前后重新完整核验 safetensors 与 retained identity。可选 operator 配置 `weight_reachability_hia` 指向固定 support profile；没有该配置就明确拒绝。请求只能断言已配置 profile 的 SHA，不能给出模型路径、kernel 路径、backend 或可执行程序。

HIA kernel 固定为已完成 388-call 资格的 ELF SHA256 `6a57e6d469f9608c9be966c7ab629341d19ab6ad4c8f745bcb9f362789a3bab8`。新的 loader 直接调用现有 F32 cohort loader 的可信文件读取与 memfd seal 检查，再通过本 support kernel 的固定四参数 borrowed ABI 调用。只新增无写入的分析 consumer；原 patch/restore 仍由原 cohort owner、journal 和反向编辑执行。

源码已实现并写入本研究分支，但本文件发布时 **尚未编译、格式化或执行新增测试与 MCP 接线资格**。前面的 388 项 native 资格属于固定 kernel，不替代新增 Rust 接线测试。

## 精确语义

请求含 artifact ID、完整目标模型 SHA、原 cohort 的五项 code/data/objective/dependency identity、一个完整 packed graph 的 hex 与 SHA，以及外部 provenance 的三个声明 SHA。图大小最多557120字节，最多4096节点/16384边；输出最多512字节。

返回明确区分三件事：

- 原 cohort artifact 确实通过完整文件和身份回读；
- HIA 确实计算了所提供动作图的正概率可达 bitset；
- 这些动作 **没有**由本工具重新执行 Actor 或验证其外部来源。

因此固定返回 `actions_provenance=caller_supplied_not_actor_verified`、`support_scope=support_of_supplied_policy`、`model_admission=false`。模型与图各自的哈希匹配不证明该图的 actions 来自该模型。provenance 字段是被绑定的调用者声明，不是签名、外部认证或策略质量证据。

内核不会归一化概率，不计算 Bellman 值。receipt 不授予统计准入或生产资格，也不能使原 admission 路径仅凭它接受候选。它只消费整数结构和重建的 IEEE 支持词。本次kernel原资格为388次；新增接线次数须另行冻结记录，不能沿用这388次作为consumer覆盖。

## 现有接口与真实缺口

| 层 | 当前状态 |
|---|---|
| `rea_inspect_model` / `rea_read_model` | 已注册的模型目录/字节读取 |
| `weight_linear_ridge_plan` | 已注册，Rust F64 ridge/shared trust region，非 HIA 浮点优化 |
| `weight_semantic_replay` / certificate | 已注册的固定 renewal 端点；不自动覆盖 First-Passage/Reset 或全局 NDU |
| `weight_cohort_patch` / restore | 已注册；可选固定 F32 HIA backend，原 owner/journal/逆编辑 |
| `cohort::evaluation_subject` | 已有 Rust API，完整回读；原研究 CLI 提供 subject op |
| 本次 support consumer | 新增实际 MCP 源码，待编译与限定接线资格 |
| 完整 Fit53 Actor / paired Campaign / gate / 自动恢复 | 既有 experiments adapter 的真实研究链路，尚非一个生产 MCP 原子操作 |
| HIA Bellman/浮点QP/自动策略最优规划 | 本改动没有实现 |

generic `weight_call` 的既有请求上限为64KiB且现有provider没有此support协议；本改动没有把图硬塞入其 query 或改变其动作白名单。

## 接入现有检查流程

先由原 `weight_cohort_patch` 创建独立候选。取得固定 provider 的 actions/完整 law DAG 后，以该候选 artifact ID 与目标 SHA 调用本 consumer。完整 Actor/数据/物理模板/数值 profile 的 provenance 仍须由原 provider 的冻结记录或后续可信 replay 单独提供。support 结果可供已声明的可达约束检查筛选反例，不能直接当质量门。

若结构被拒绝，现有 orchestrator 可调用原 `weight_cohort_restore`，使用这一恢复操作自己的稳定请求键，并核完整结果等于 parent SHA。若进入既有 paired Campaign，则沿用原 alpha ledger、provider 和 quality gate；拒绝后的恢复仍是同一 owner。不能新建第二套交易、回滚或 alpha 账本，也不能把旧曝光样本当 fresh。

对未知 patch/restore 结果，必须先按原 job/request 身份对账。不得因本次consumer新增而换键重放未知旧事务。

## 身份兼容与资源

为了复用实际可信 loader，仅将 `weight_artifact_hia_patch.rs` 的两个读取/封印 helper（含非Linux读取分支）改为 crate 可见；其执行逻辑、F32 kernel、journal格式和反向编辑未变。但是原owner的implementation digest本来就包含这个源码文件，**所以可见性变化仍改变原操作实现身份**。旧已完成请求键跨这个新source不保证透明重放，原规则必须保留；不能绕过冲突。旧 artifact 的验证与原kernel身份恢复规则保持，新的恢复操作须使用其自己预声明的稳定键。

配置缺省 None 被跳过序列化，原未启用配置的 JSON/policy identity 应保持不变；专门写有边界测试。配置的路径、profile hash 变化属于 operator policy 变更；请求expected_profile只负责断言匹配。

一项有界 worker permit 持有到原生调用及第二次回读真实结束；RPC 取消或30秒响应截止不会主动 abort 已开始的只读 native工作。receipt原子性依赖已固定 ELF、有效不重叠借用、可信loader/libc/硬件，并且研究目录不被敌对写入。输入/output有额外canary；native拒绝时要求完整输出仍为原sentinel，成功时还检查root与tail padding。没有新 Actor、价值DP、世界、质量样本或统计槽。

## 后续验证范围

八个新测试针对未知参数拒绝、目标/objective错绑、hex/SHA/长度与allocation界、拒绝no-write/canary、成功root/padding、错误profile/kernel和配置身份。另保留既有disabled-config身份测试与共享loader相关必要回归。它们尚未运行，不能声称通过。

新增stdio资格只使用已存A3完整模型与一个已保存图，验证真实MCP注册、artifact回读、固定native输出、错模型/错图/错profile拒绝和原owner恢复读回。不会重跑原388、Actor、BP、DP或科学样本。所有原失败、source变更和新二进制身份须另保全；不沿用其他commit的full CI结果。
