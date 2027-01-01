# HIA Runtime、MCP 与跨平台审计（本轮证据）

## 1. 精确源码身份

| 对象 | 审计身份 | 状态 |
| --- | --- | --- |
| Hepta main | `0ca4420df08f2223a8b8a8bcf83363d0ab7729d1` | 本轮 GitHub 实读 |
| Hepta PR #1316 | `0ff780faf809fc111aaa89a6531c34a2171e429a` | draft/open，领先 main 16 commits |
| Runtime main | `f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9` | 本轮 GitHub 实读 |
| Runtime PR #476 | `e0a0837f9fd91a3b285d174d121e251369b2f8f9` | draft/open，领先 main 2 commits |
| 新 Runtime 修复 | `71d6a5f1910b1942255328c25abe438658a2ef8d` | 独立 `fix/hia-launch-unknown-bb66`，父提交 e0a0837，未移动 PR #476 |
| 新配对编排 | `f899f82d98d9388da5d297cb8c2f5bc1b4165231` | 独立 `audit/hia-runtime-pair-bb66-0ff780f-e0a0837` |

源码 checkout 保存在 /home/agent/hia-audit-bb66-runtime 下的两个隔离临时目录。原始 /workspace/scratch/f50ded599aaa 中的 checkout 未更改。

## 2. 已存在的成功 CI 与旧失败的精确原因

Hepta 0ff780f 的 Core push run [50010516882](https://github.com/TrillionniumFoundation/Hepta/actions/runs/50010516882) 成功；native job 154158728087 的实际 checkout 日志是完整 0ff780f SHA。Formal push run [50010516959](https://github.com/TrillionniumFoundation/Hepta/actions/runs/50010516959) 成功。相应 PR Core/Formal 与 NDU lane 也成功。

Runtime e0a0837 的 [50005497494](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50005497494) 成功。exact-head job 154141868935 的实际 checkout 是完整 e0a0837 SHA；all-features nextest 为 2866 passed / 46 skipped，no-default-features 为 2821 passed / 34 skipped；fmt、check、clippy 及原有额外门禁通过。不能把跳过的用例算作通过用例，也不能把旧候选的成功转移给新修复 71d6a5f。

旧 audited 集成 [50005497537](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50005497537) 绑定 Hepta 58062c5f39e73b652f1979e979e4a7908203dcc6 和 Runtime e0a0837；旧 common 集成 [50005497490](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50005497490) 绑定 Hepta 208aaa493ddcb8f29aa8d2e64afe989eec9fd631 和 Runtime e0a0837。它们不是当前 0ff780f+e0a0837 配对。

独立下载并验哈希的 audited 原始 artifact：
- artifact ID 17095852449
- zip 字节数 123235636
- SHA-256 0e5cdc87ee21197e6b641286a67c6936a36c83999c8423d0ef8d04cc036c00ba
- 其中 hia-common-native/report.json 的 status=HOLD，错误为 Runtime and Hepta do not share exactly the same catalog bytes。
- transport_sessions 与 checks 均为空：该 lane 在真实 MCP 执行之前因目录契约不一致而停止。它的 cold、language 与 Typed 阶段已经成功。

原始失败记录完整保留；没有删去或重写失败。

## 3. 新 CI 已启动，尚不能宣称完成

1. [精确双仓配对 50041768107](https://github.com/TrillionniumFoundation/Hepta/actions/runs/50041768107)，job 154265476441。编排 f899f82 固定 Hepta 0ff780f 与 Runtime e0a0837。基于以前真正成功的完整配对 workflow，仅更换两行源 SHA。保留 cold 180 秒 + cleanup 3 秒、实际 SSH/MCP、Typed、ARM 组件、原生 slot_status 等所有门禁。历史失败 lane 未动。
2. [Runtime 新修复 50043090656](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50043090656)，exact-head job 154270047738，目标 71d6a5f。完整 Runtime 门禁。push 的 prospective-merge job 按原 workflow 条件 skipped。

此文件初次写入时两个实际工作 job 均 queued，未获得 runner，因此没有最新成功/失败与实际 checkout 日志。后续状态应写入单独 CI receipt 或更新本节，不得把 queued 写为 PASS。

## 4. 本轮已完成的本地验证

| 检查 | 实际结果 | 范围 |
| --- | --- | --- |
| test_hia_arm64_scalar + test_hia_android_arm64_scalar + test_hia_aarch64_main | 36 passed, 0 skipped | 当前 Hepta 0ff780f 的源码及对象产生控制；不是 ARM 设备执行 |
| test_hia_native_helper_mcp_integration.py | 修复前与修复后均 108 passed | Python source/admission controls；不是 Rust 编译或真实 MCP 端到端 |
| test_hia_slot_status_mcp_integration.py | 修复前与修复后均 10 passed | slot 源契约控制 |
| rea_compatibility_ledger.py check-mapping | PASS，229 OPEN / 0 qualified | 映射一致性；不等于上游 API 功能已经移植 |
| git diff --check | PASS | 两文件 Runtime 补丁空白检查 |

一次早期测试命令误写不存在的 test_hia_linux_aarch64_scalar module，其余 26 个用例通过但该命令整体有 import error；修正为真实 test_hia_aarch64_main 后得到上表 36 个通过。此工具调用错误不是产品缺陷。

本地未发现 Rust 1.95.0 / cargo / rustfmt；新 Rust 回归尚不能宣称已执行。完整 CI 是实际验证门禁。

## 5. 现场发现与最小修复

现场默认 HIA catalog 的 SHA-256 是 61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8，仍为旧的十一工具部署与 v8 语言描述。当前两个候选仓的十二工具 catalog 逐字节一致，SHA-256 是 371182cec6e3ed90180f7ac0e1676149b2f3a66a771502b3072edec9bfac98c4，新增 hia_slot_status。这说明源码与部署存在差距，不证明发布已完成。

原请求：
- lowering read: x230 / 1a247017c5c-e37d-1094c，request SHA-256 2df94602005912b00dc67c35c68e021810ee3c5d8827436cb3e045aba2c89220。
- objective artifact: request_key hia-audit-bb66-20261217/objective，x230 / 1a283c12812-774e-1baf，request SHA-256 8d5bafe0795dc15c036a5135a8c546f04c8a940688cb93ba236ab4f08ec34f6a。

它们收到 accepted 后，原请求观察变成 unknown；原 job 的 process_status/read 报 remote helper private_job_directory FileNotFoundError。本轮独立 process_status 也看到这两个原 job 的目录缺失。未替换 key、未重放 effect、未取消 unknown job，未部署。

源码明确存在的呈现缺陷：
1. src/mcp/runtime/jobs.rs 的 preserve_launch_outcome 在 ACK 无效或 transport 错误时，保留 job.launch_state=launch_unknown，返回 launch.outcome=unknown。
2. 新 start 返回 job + launch，并不含 status。
3. hia_provider 原 Ok(None) 只检查 status.effect_outcome、status.outcome 与 job.launch_state==unknown，漏掉真实的 launch_unknown 和 launch.outcome。
4. 因此原始启动结果已经不确定时，HIA 首次响应仍可能被标为 accepted，直到下一次 lookup 的 status_unknown 才显现。

补丁 71d6a5f 将判断集中到 incomplete_observation_with_contract，增加真实 launch.outcome 与 launch_unknown 判断，保持原 operation 与 observe_original。两个 Rust 回归覆盖五种不确定 envelope，以及确认 ACK 后 absent status / running 仍为 accepted 的两种情形。此补丁不改变 launch、replay、jobdir 或远端状态。

现场缺失 jobdir 的底层原因尚未证明。源码上的物理 host binding 漂移有独立显式错误，不能仅由 FileNotFoundError 推断 HOME/SSH 配置错。一次只读 process_list(host=x230) 为查原 launch_state 而发起，MCP 请求超时，未重复。

关键限定：这个修复改善诚实呈现，不恢复丢失的远端输出，也不把 unknown 转为 completed。

## 6. 真实跨平台能力

| 平台/route | 当前产生能力 | 当前界限 |
| --- | --- | --- |
| Linux x86-64 native | HIA Core 直接数值机器码/ELF64；对象和受限 shared | 默认 producer 仍为 Python；链接和宿主依赖未消失 |
| Linux x86-64 selfhost | HIA 自有原生编译器，受限 primitive v8/v9 scalar-export 对象 | 需要显式 compiler manifest + SHA；不是整个语言、worker、Runtime 自举闭环 |
| Linux AArch64 aarch64-direct | primitive v1–v8 scalar / CFG / byte-resource 直接 A64 数值指令与 ELF64 对象；显式 CALL26 imports | hosted Python reference；object-only；非自举；无 MCP producer；native_execution_established=false；不是整个后端 refinement proof |
| macOS ARM64 | primitive v8，单函数单块、0–6参数、<=64操作、u8/u32/u64，const/wrap add/sub/mul；Mach-O64 对象 | 无 calls/buffer/effects/CFG/FP/SIMD；不支持 iOS；MCP 对象 profile 不授予 evaluate/adopt/rollback |
| Android ARM64 | 与上述相同的有限 scalar subset，ELF64 对象 | 设备 qualifier 使用 freestanding syscall observer；不是 Bionic/JNI/App/GPU/NPU 交付 |

Mac/Android 可显式选择 HIA lowerer/container/Core/JSON 等组件 owner，由 Linux x86-64 原生 HIA helper 产生 ARM 对象；这不等于编译器已经在 ARM 自举。其托管请求/发布路径仍然存在。

仓内 qualifier fixtures 包含 11 个程序 / 868 个 case，历史设备证据可用于对应源身份；本轮 36 项 source controls 并非对最新 0ff780f 重新做了那组设备执行。构建 profile 自身明确把 native_execution_qualified、whole_language_self_hosted、whole_native_delivery_qualified、backend_refinement_proved 置为 false；不能把描述文件当作 proof receipt。

同一 Core 子集可以显式分别生成多平台对象，但不是一个机器码文件在所有设备通用。LAN 中 host 可达及可执行授权只证明 Runtime 的控制面配置，不替代 ISA、OS ABI、系统 API、资源模型和应用分发支持。目前不能主张一套完整 HIA 应用代码兼容 LAN 内所有手机和电脑。

## 7. MCP 接入结论与未闭合工作

Agent 不必在预训练中认识 HIA 才能工作。工具入口已经提供固定 catalog、discover/read、artifact、verify、emit、evaluate 与受条件约束的 adopt/rollback；新候选另有 keyed slot_status。Agent 可通过 discovery 学习语法、目标 profile、能力边界与错误规则。直接机器码 emitter 是执行/验证链的后端，Agent 的可审计接口是整个请求、artifact、profile、receipt 和操作身份契约。

当前应先完成新 exact pair 与修复 exact-head CI，再合并相匹配的候选；部署作为独立步骤保留实际安装 manifest、catalog/worker/backend hashes、tool list 与原始操作恢复证据。不能仅根据源码过 CI 宣称现场已十二工具、已使用 selfhost，或原未知操作已恢复。

后续技术 blocker：
- 新修复的完整 Rust 测试与 exact-head 证据。
- 精确双仓配对的实际 SSH/MCP 与 native slot_status 完成证据。
- 原始 unknown job 的 launch/remote publication/结果恢复证据；保留 observe-only 原身份。
- 完整 Core 到各 target 的语义覆盖、ABI、运行时与同源设备执行。
- ARM 主后端纳入显式 MCP producer 之前的 profile、schema、对象与执行资格界限。
- 整个 worker/JSON/SQLite/SSH/Rust 宿主替换不是几个 HIA native helper 即可完成；需按所有权逐项闭合。

## 8. 后续现场验证与环境恢复记录

root 后续用同一 primitive-v8 affine Core（SHA-256 8f4dcf9c65ae008946f84da0fb2876e8b4964e907ea4af47639487f61a12f737）在 Linux x86-64 原生执行 512 例，并在实际 Mac ARM64 上执行同源 Mach-O 521-byte 对象 512 例。Mac 对象 SHA-256 39fbca75ddc1aa1e81182cfb930e4b8b803fc04779818e1686f482fdb29cabe0；原 job 1a283c85973-774e-1c18 terminal succeeded/output complete+durable。子代理在环境失联前独立读取原始 process output，对比全部 512 个完整 x0 值并复核对象哈希。它证明一个小型标量程序的真实两架构执行，不等于整语言、Android 或通用 ABI 资格。

2026-12-17 11:38 UTC 的两个新 CI job 都尚未分配 runner（runner_id=0，ubuntu-24.04）。两仓 in_progress 均为0；官方 GitHub Status 当时 Actions 为 Operational。不能把 queued 当作成功，也没有证据把原因归结为已确认的平台故障或计费额度。

只读探测找到 Mac 和 ai395 已安装 Rust 1.95.0/cargo 1.95.0/rustfmt 1.9.0，随后按授权在 ai395 新隔离临时目录尝试精确 clone+fmt。该原 job 1a283d09a20-774e-1ca0 因 Errno122 Disk quota exceeded 终止，state=failed/exit_code=1，output_complete/output_durable/terminal_publication_confirmed 均 true。没有执行 Rust 测试，没有清理他人文件，没有重试该 effect。此前 free space 约13GB不等于用户quota可用。

Mac 独立隔离原 job 1a283d30a61-774e-1ccb 已启动，初始1MiB quota probe通过；本报告提交时仍 running。将继续取原 job 输出与 exit，不能把启动回执当作 fmt 或测试通过。

本轮本地执行环境曾 offline 并重新建立，/home/agent 临时审计目录随后不再存在。源码补丁71d6a5f、配对编排f899f82与本文件通过 Git 保存；源 GitHub Actions 原始 artifact 仍可按其ID重新读取。此前临时日志不能在重建后被假称仍存在。此备份不改变产品分支，也不改变正式门禁。
