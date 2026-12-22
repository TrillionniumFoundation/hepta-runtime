# 实际 F64 权重事务：HIA 输出接入正式 Rust MCP，完整回滚通过

## 结论与边界

本次唯一隔离事件已完成：HIA 原生内核实际产生 196 个 F64 参数的候选载荷，其中 49 个参数改变、147 个参数逐字保护；正式 Rust MCP 使用该原生输出作为 replacement 的唯一来源，完成两个 safetensors tensor 的精确字节编辑。随后保留既有质量拒绝决定，通过原生逆编辑与 Runtime 正式 restore 两条独立路径恢复父参数，最终完整 **2,248 字节**文件与原父文件相等。

原 H 任务 `1a29d461ee1-d253-9761` 为 durable `succeeded`、exit 0。原 stdout 在工件 fsync 后记录 `completed=true`、`resource_pass=true`。所有 45 个本次原始结果文件已经通过正式只读接口回收，共 **830,696 字节**，逐一核对长度与 SHA-256；额外的保存工件审计没有重跑 native、模型、Actor、DP 或拟合。

**这关闭的是实际 F64 参数事务的工程接口缺口。候选仍然被拒绝，未获得新的模型收益证据，未被生产采用。** 完整事务由已审 HIA 研究内核、Rust 存储/工件工具和 Python 协调组成，不是全 HIA 自举系统，也不是 live v8 已提供 v9 buffer 导出的证明。

## 实际修改了什么

| 对象 | 固定身份与作用 |
|---|---|
| 事务父参数 | 已封存的 `direct_joint196`，196 个 F64 字，1,568 B，SHA `b242da13ff2d90384bd3ac209a309dcefe7ae5190c341f6141730a7986f4b075` |
| 科学候选 | 已封存的 `minimum_norm_qp49`，1,568 B，SHA `647894239473781b73a1100ec199aed59f66bdeda977c343ccb487593c67c763` |
| 修改范围 | 4×49 theta 行布局的 0-based 索引 49…97，即第二行的 48 个 W2 字和一个 b2 字 |
| 正式 tensor 编辑 | `network.w2` 的索引 48…95，随后 `network.b2` 的索引 1；dtype 均为 F64 |
| 保护范围 | 其余 147 个 F64 参数及全部 680 B header 原字不变 |
| 参数工件 | 680 B header + 1,536 B W2 + 32 B b2 = 2,248 B |
| 实际不同字节 | W2 347 B、b2 7 B，共 354 B；“49 changed words”不等于 392 个不同字节 |

父文件 SHA 为 `c6eeb734589cbf0312622b21c33deae9297eed287bd80429ce18f49b15fd365d`。仅改 W2 的中间文件 SHA 为 `e38fb0af97a4f1545ef47ece71654daabbd3c78e63b631c4fbdae0dbaaa35f8c`；完整候选文件 SHA 为 `81e044820a1ac31b40663b33a8ac473f5322c52d108be34f6a8107e61a39178b`。最终恢复文件重新等于父文件 SHA，并完成全字节比较。

header 中的历史 `research_event`、`research_epoch` 原字保留，表示工件来源；本次当前 epoch 由冻结协议、HEAD、journal 和质量决定绑定。它们不被混称同一事件。header 的 `view_contract` 明确当前参数身份放在外部 manifest。

## HIA 与正式 MCP 的实际执行链

本次复用已封存的研究 v9 HIA 内核 `wsp_f64_words_stage_v1`。精确 `.so` 为 21,920 B，SHA `a7304ec0a2795dba0f7fec25412c0137d780cb789624a301cbcbddafdb8aa4ef`；HIA 源 SHA `4154eeec3436ee9cd878c6de84d43de82783c29c4dccd72c6cafdd8082f92214`；Core SHA `e69999069185039f0af756aaa653e366a9321638bf5d7fbc6e853f88adcac0b9`。调用权限来自本次明确的审阅授权，不来自序列化数学回执。

该核是整数原始字事务：检查 wire 头、尺寸、完整父字、F64 有限性位、严格有序编辑位置和预期旧字，再输出候选字。它没有执行浮点优化或新的权重求解。原生 ABI 是只读指针/长度与独占可写指针/长度；两块映射分离，输入只读，调用后核查输入和 canary 未改。实际通过固定文件描述符加载精确 `.so`，没有调用 live HIA adopt、verify 或 emit。

本次顺序及证据如下：

1. 建立 generation 0 父文件；正式 `rea_inspect_model`、`rea_read_model` 核 F64 tensor 字节，打开原父工件 session 并保存完整快照。
2. 原生 forward 调用返回 0，高 32 位为 0；1,568 B 输出与已冻结候选逐字相等。原始调用观察耗时 26,861 ns，仅是该单次调用记录，不作为普遍加速结论。
3. 两次 `weight_artifact_patch` 的全部 49 个 `replacement_hex` 逐一来自实际 `NATIVE_forward_OUTPUT.f64le`。每次都绑定完整源文件 SHA、tensor、索引和精确旧字。
4. 正式工具再次 inspect/read 完整候选。原父 session 在编辑前后读取的 2,248 B 快照完全相等。
5. 在 active generation 仍为 0 时，原生 inverse 从实际 MCP 候选参数构建逆输出。返回 0，高字为 0，输出等于父参数；原始调用观察耗时 25,045 ns。
6. 客户端 CAS 把隔离 HEAD 转为 generation 1；绑定已保存的科学失败回执，明确质量拒绝。
7. 正式 `weight_artifact_restore` 先恢复 b2，再恢复 W2。这里使用的是 Rust 工件存储保留的逆 manifest，独立于 HIA inverse 的输出来源。
8. 两条恢复路径全字相等，客户端 CAS 提交 generation 2，完整父文件恢复。

`MCP_TRANSCRIPT.jsonl` 记录 **16 个有回应 RPC**：initialize、tools/list 和 14 个工具调用，另有一个 initialized notification。14 个工具为 inspect 2、read 4、session open/query 各 1、session read 2、patch 2、restore 2。原 MCP 正常退出，无工具 error、未知 mutation、强制关闭或截断尾行。

保存字节审计还核对了四个 Rust artifact manifest：每个精确旧字与源文件对应，按 manifest 的 file offset 应用原字替换后，结果逐字等于该正式工具保存的目标工件。两个 restore manifest 的预期/替换方向与原 patch 相反，完整父 SHA 一致。

## 质量决定与生产限制

本事务复用原评估回执，不重新评估 305 个已曝光世界。事务父为 `direct_joint196`，保留的 mean-quality 失败理由的评估基线为 E6；两者在绑定回执中分别标注。

原回执 SHA `6ec8af75534ffb131f89512eedb9cdcbae7c76fd88b665d9d5538dcd13986c2f`。本次绑定决定 SHA `fe766240ae83aff29177512a902d887fba4abb74634cb62ab840f49ad87cc34c`，关联当前候选/父参数、完整候选文件、epoch、generation 1 和该代 HEAD。保留理由为 `learned_mean_utility_not_improved` 与 `production_NDU_unqualified`。`quality_qualified=false`、`eligible_for_adoption=false`。

质量 schema 由客户端解释。正式 Runtime 没有被改写成服务器端质量强制器；本次也没有生产激活、训练服务修改、订单操作或真实模型推理。清晰的结果是：**失败候选可以经过实际参数编辑与检查后被拒绝，并逐字恢复父工件。** 这与“候选质量提升”是不同验收轴。

## 运行时身份、权限与成本

本次使用 X230 上新构建、独立保留的正式 Runtime CLI：

`/home/qian/HeptaWspRead49X230Build0b80V1/retained/hepta-runtime`

该文件 61,627,936 B，SHA `1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52`，单链接、mode 0700。来源是固定源码 commit `3c9ee04059f2e9b5f7258b9f1ed7fa6e80e8283d`、tree `0239a5b8aacf88df4aad5a074962e19b7486b4a6`；本次 opt0、no-LTO、locked/offline build 是独立二进制身份，不冒称为丢失的旧 release binary。构建后的原始结果和自有临时 target 清理已另行发布。

该 CLI 在专有 root/config/state 内运行，`weight_workers={}`，没有修改现有安装或扩大现场 roots。HIA native load、F64 工件操作和客户端代际 CAS 的授权范围均限于本次隔离事件。

| 计账项 | 原始观察 |
|---|---:|
| 事务 self CPU | 0.579237 s |
| 已回收子进程 CPU | 0.849686 s |
| 事务两者合计 | **1.428923 s** |
| 事务 wall | **1.501303056 s** |
| self max RSS | 59,892 KiB |
| 累计已回收 children peak RSS | 60,488 KiB |
| Python 结果文件含 manifest | 808,864 B |
| 确认的 Runtime artifact 文件 | 21,832 B |
| 原生调用 / MCP 工具 | 2 / 14 |
| 新模型 / Actor / DP / 拟合 | 0 / 0 / 0 / 0 |

child peak 是 `RUSAGE_CHILDREN` 累计峰值，不是逐 worker 独立峰值。source 推出的 parser 调用数不是实测进程计数。

实际封套为单 CPU、H MemoryMax 1.5 GiB、75 s H 外层与 60 s Python alarm；父/MCP CPU soft/hard 10/25 s、AS 768 MiB、文件 soft/hard 2/64 MiB、NOFILE 512。原 parser 自身的 CPU 25/25 s、文件 64 MiB、NOFILE 64、30 s wall 守卫没有放宽。总 CPU 24 s 是终末验收门，不能称为跨全部进程硬聚合上限。Python 输出写前 4 MiB 帽与终末 8 MiB 口径明确；后者只覆盖 Python 结果及确认的 Runtime artifacts，不包含所有 Runtime 内部 audit/snapshot 元数据。

构建 CPU 334.453017 s、wall 341.316253 s另计，不隐藏在 1.43 s 的事务成本之外。运输、档案和本地保存字节审计也单列。没有把本次单目标参数事务的速度推论为模型质量/总研究成本优势。

## 原始证据回收与仍未闭合项

原输出 manifest：4,420 B，SHA `af405f37997d6744089f845dd7d4ac14a23f5cc9dc40057d76dea74538db53c7`；其中 36 个结果文件，加 manifest 自身及 8 个 Runtime 工件，组成已完整回收的 45 件原件。`DIRECT_TRANSPORT_VERIFICATION.json`、`SAVED_TRANSACTION_AUDIT.json` 和独立审计源码给出逐件身份及实际断言。

一个额外的只读运输打包请求 `1a29d4b0558-d253-97cc` 为 launch UNKNOWN，两次正式 status 报 remote job 目录不存在；未重派，未把它写成已完成。随后通过正式 `read_multiple_files` 与绑定 immutable version 的 `binary_read` 完成原件回收。一次二进制读取 SSH 断连也保留原回执，随后同一原文件只读恢复。它们属于运输记录，不改变早已 durable 成功的参数事务结论。

本次没有重新运行已通过的 partition 13-query 资格、F32 事务或历史科学实验。odd 的 111-case native/VM、risk-bound 资格、旧 fee 云任务 UNKNOWN 仍不由本次 F64 事务关闭。研究 v9 buffer native 核也没有因此变成 live v8 的通用导出功能。

已发布来源：

- [X230 固定源码构建完成证据](https://github.com/TrillionniumFoundation/hepta-runtime/tree/d5d1be70d392f79390e473aef03c769ef788d034/experiments/weight/read49_f64_x230_build_20261221_0b80/completion_v1)
- [本事务五源、接口和冻结输入审阅包](https://github.com/TrillionniumFoundation/hepta-runtime/tree/3f35449c4cecd6658ef004b8c2cd9cd7da073e13/experiments/weight/read49_f64_x230_hia_bridge_20261221_0b80/preparation_v1)
- [唯一执行前冻结版本](https://github.com/TrillionniumFoundation/hepta-runtime/tree/0335783201d5bf5597ba1071e1b48f4ebc36fc29/experiments/weight/read49_f64_x230_hia_bridge_20261221_0b80/preparation_v1)

本次完成证据目录为同一项目 `completion_v1`；确切最终提交及 Library 身份见随交付的发布收据。完整本次原件归档不包含 61.6 MB binary 的第二份副本，binary 按上述完整 SHA 单份保留；早期大评估输入仍由冻结输入 manifest 及已有原始档案绑定。
