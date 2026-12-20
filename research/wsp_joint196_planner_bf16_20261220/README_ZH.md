# HIA BF16 scatter / undo 人工资格完成；Joint196 计划接口仍待软件测试

本次唯一新增 native 实验已完成：**17 个预定人工用例全部通过**，包括最大 32,768 字块、正负零、次正规数、原样逆恢复和拒绝不写输出。程序按原冻结协议执行一次，未重试、未调用模型前向或优化器。`BF16_ARTIFICIAL_RESULT.json` 是实际结果；`source/` 保留本次执行的原字节源码。

## 当前证据与范围

| 部分 | 已完成内容 | 仍未完成内容 |
|---|---|---|
| HIA BF16 字节内核 | 1 次 assembly、2 次 emission（含 wrapper 内部）、1 次 shared link、1 次目标 ELF 加载、17 次 native 调用；17 次独立字节参考；34 次浮点环境读取不变 | 真实 Qwen 两张量逐块资格、完整模型文件事务、BF16 MCP 路由 |
| 原样撤销 | 从保存的 native 输出独立核对两条 forward→undo 链；最大块和特殊位型均逐字恢复 | 不能据此声称完整 safetensors 文件原子发布已实现 |
| Joint196 计划模块 | 真实 owner typed request/inverse 接口、Q147/B49 语义目录、证据域绑定源码；8 个预写人工测试 | 未编译、未运行测试、未安装新 route；没有原生最优求解器 |
| 精确线性检查 | binary64 系数与参数按任意精度整数检查有理 RHS 的实现；3 个预写测试 | 未编译或测试；是 Rust host checker，不是 HIA solver；不证明所有约束均已覆盖 |

真实 Qwen 参数读取、checkpoint 编辑、模型 forward、Actor、DP、优化器、生产发布在该人工事件中均为 **0**。Rust 新增 11 项测试也为 **0**。此前原生头和 MCP 资格没有重复执行。

## 字节与 ABI 合同

新导出 `hia_bf16_scatter_undo_v1` 使用整数与字节操作处理 BF16 原始 16 位字，不经 F32/F64 数值转换。记录为 `(local_index:u32, expected:u16, replacement:u16)`，索引严格递增、唯一且非空修改。全部记录检查完成之后才写输出，输出包含完整修改块和交换 before/after 的 inverse 记录。C ABI 返回 u64，高 32 位为 wrapper 状态、低 32 位为内核状态。

头中的 artifact/plan 承诺由 host 绑定和验证。内核没有计算完整模型 SHA，也不解析 safetensors。未编辑位置原字直接复制；本资格没有要求每个未编辑字均有限。最大块的 input+output 共 655,488 B，低于 borrowed-byte wrapper 的 1 MiB 边界。完整证明见 `PROOF_ZH.md`；该稿是执行前推导的原文，实测支持范围以当前结果为准。

已通过的目标 ELF 为 30,240 B，SHA256 `34962dff1f8619a0dab6791b758da4ba0ce548c45c20d363e6ae301d25cbff52`。编译器实现身份为 `1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275`，独立回读确认全部 65 个源码/编译器/主机 pin 未变。

## 成本与监督

| 口径 | 实测 |
|---|---:|
| worker wall（生成最终回执之前） | 0.9227791759985848 s |
| worker CPU（同口径） | 0.841026086 s |
| owner wall | 1.1208261730062077 s |
| owner CPU | 0.00486578800000001 s |
| owner 回收的全部子进程 CPU | 1.100195 s |
| 最大子进程 RSS | 41,652,224 B |

worker CPU 已包含于 owner 回收的子进程 CPU，不能相加重复记账；wall 也是嵌套时间。监督使用独立进程组与 parent-death guards，不声称 cgroup。RLIMIT_CPU60/61 限制 worker 自身，不等于编译子树合计 CPU 限制；完整回收成本另行记录。外层进程 exit0，子进程已回收，无自动重试。

## 准备历史、完整证据与复现边界

`BF16_PROTOCOL_PUBLIC.json` 保留数值预算、fixture 顺序、源码和运行时 pin，但以逻辑角色替换物理路径；它明确是公开转录，不冒充原可执行私有协议。原协议 SHA256 为 `1a80dd7d7fcbcf00ade5893a4471eacdc13c3cf3ad898b2d855a3b360b3d7de8`。准备后的唯一变化曾是监督方式注释澄清，未变更算法、17 用例或预算；旧版本仍保留。

完整人工事件私有证据包为 388,308 B，SHA256 `524e04e0c903701e6648e31699bd8810947346422cf65a4439b0686a74cc8404`，含 98 个 payload、全部调用输入/输出、ELF、owner/worker 回执和独立字节回读。已保存的依赖准备包版本 1 为 6,409,040 B，SHA256 `87f09fd79ec06dd6afeb2881a62838aedf1e172af11131842edc6e5bc44fdbd5`，含完整 52 项编译器闭包和 7 项 host images。两包均已 CRC 和逐文件 SHA 核验并持久保存，可供授权用户恢复。

`preparation_snapshot/` 原样保留执行前报告，因此其中“未执行”是历史状态。`prepared_rust/TEST_PLAN_PREPARED_ONLY.json` 则仍是当前待执行的 Rust 测试草案：必须完成独立 722 文件 stage、实际 runtime/依赖回读、完整协议与保存后，才可进行单次 11 项软件测试。本次发布只新增研究目录，没有修改运行中 server、生产指针或既有 owner 核心。

## 价值证据不自动升级

`EVIDENCE_SCOPE_READBACK.json` 绑定已有 all49 与 Fresh6 汇总。939b 在已暴露 49 世界的条件证明不覆盖新世界；Fresh6 相对 576 每条 law 的 IID 为 18 增 / 7 减 / 39 等，OOD 为 4 增 / 3 减 / 57 等；四端点 Holm 调整 p 为 0.1731410026550293 和 1，均未拒绝预定符号原假设。接口保持 `quality_admission=false`、`new_world_generalization_checked=false`、`global_NDU_promotion=false`。这里没有将保存的 LP 或价值结果称为原生求解器。
