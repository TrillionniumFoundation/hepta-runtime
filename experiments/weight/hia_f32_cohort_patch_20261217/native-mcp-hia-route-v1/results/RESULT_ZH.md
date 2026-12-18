# 原生 MCP → HIA cohort route：实际资格

现有 MCP weight_cohort_patch / weight_cohort_restore 已接入 operator 固定 HIA 安装，复用原 owner、四并发许可、effect fence、immutable intent/journal、manifest、精确半径与逆编辑。请求不能选择 kernel/profile/backend。未配置时旧 Rust 格式和行为不变；HIA artifact 缺配置或身份改变会拒绝重新解释，旧 Rust artifact 在启用 HIA 后仍按 Rust 恢复。只用隔离研究配置，没有改变在线服务。

## 冻结身份

Rust 变更源 d33da477d947d5189f77de1e7fd849eeaa11b234；660 文件 manifest acbbb2068dc792140671f9e4f38ee49bf00fb4664250051b18099221495421ca。driver 冻结 817746a19f794a78248930737fdccac908288b08；二进制与执行冻结 83bde33902675aeff3cd12abc9f12aaca8740f72，8 文件远端逐字复核。

MCP 91,457,064 字节，SHA256 8d5c471ab81d0336337e0ade23628a1b90f4dc5721a6b3d45210ba27ce149ae2。完整安装、输入和 driver pins 见 EXECUTION_FROZEN.json 与 ROUTE_PROTOCOL_FROZEN.json。

完整父本 f4ffb8bb…与旧候选 c8d26718…均17,592字节、4张量、4,324个F32字，使用旧资格98编辑字。它们不是最新932b178科学候选，后者另冻运输资格。

## 实际结果

| 项目 | 结果 |
|---|---|
| all-feature main 首次构建 | PASS，110.061 s；未重复 |
| 首次 all-feature 测试编译 | LLVM OOM / exit101，0 tests；原stderr保留 |
| 修正后 all-feature 专项 | 24/24，2768 skipped；编译+测试166.989 s，nextest6.315 s |
| 修正后 no-default 专项 | 24/24，2753 skipped；编译+测试251.957 s，nextest5.810 s |
| 实际 stdio | 84.586565 s；succeeded/exit0，输出complete/durable |
| 工具调用 / 会话 | 20 calls / 7 sessions |
| 预期拒绝 | 9/9，artifact/journal前后快照不变 |
| artifact / native readback | 4完整artifact / 4 inspect-read调用 |
| 新Actor/质量episode/planner/gate/slot/entropy | 全部0 |

原 OOM 的真实 rustc 采用 opt-level1/codegen-units1，parent cargo 全局 --config 未进入 nextest 内部编译。改用安装版 nextest 的 run --config 后，仅继续未完成测试；保留2CPU、12GiB cgroup、10GiB address space、每步900s。源/依赖和已成功 main 不变。专项通过不代表 full CI。

成功覆盖 HIA patch/readback/replay/restore/readback/replay、请求注入 backend/path 拒绝、无配置同request重新解释拒绝、缺HIA安装恢复拒绝、错误profile pin/改变identity/损坏ELF拒绝、旧Rust artifact在HIA开启时原路恢复及配置移除后重放。

7成功owner receipts对应4 artifact，source_modified、incumbent_pointer_modified、production_eligible全false。5次HIA kernel仅为已执行路径的控制流推断（首次/重复patch、首次/重复restore、changed-identity在intent冲突前prepare），未做独立进程计数。

## 生命周期及证据边界

7 child全部退出、原reader全部join。实际session exit_code全为-9；原client采用terminate→最多10秒等待→kill fallback，因此不能称“优雅退出”。此次协议要求无遗留child/reader，已满足；native MCP优雅SIGTERM退出仍待独立修复。

原driver的preflight在try外，close_session异常可能阻止后续transcript/RESULT写入。独立静态审提前记录了这个边界；冻结后未修改。本次成功保全所有calls、sessions、receipts、snapshot、RESULT和supervisor终态。原OOM和机械修正均保全。记录绑定owned pipe/call-id/固定binary，但不是外部签名，不抵抗拥有研究目录写权限的敌对host。

## 模型与剩余工作

0新质量评估，没有改变world/seed/半径/统计阈值。旧固定样本mean gain +0.301875对应原HIA gate0并恢复父本，model_admission仍false。本次软件接口成功不代表统计准入或实盘收益。

精确研究源仍缺full dev/release gates；main dca160a9与原研究659源619相同、40不同/缺失，不能借用main CI。ridge/shared trust-region仍是Rust；HIA浮点规划缺口见 HIA_PLANNER_CAPABILITY_AUDIT_ZH.md。后续正概率可达kernel另冻，不能称完整QP已HIA化。

完整远端原包127文件（126 payload+manifest）逐SHA验证：493,054字节，SHA256 eda53edcf59ba67b6250e989b73e4b32a1d02c4bd7eea852dbb5de026e370005。最终新包附完整660源、控制器/终态、root Rust静态审、独立driver审与能力绑定；未重复上传旧MCP v2包。
