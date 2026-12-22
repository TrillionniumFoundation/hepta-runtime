# 现有 Runtime 参数入口：科学拒绝与原字回滚的最小客户端增量

## 已实际完成

本目录增加可调用的严格研究客户端 `admission.assess(evidence, slot)`，并通过现存 **hepta-runtime 可执行文件的真实 stdio MCP** 完成一次 `weight_artifact_patch → reject → weight_artifact_restore`。随后客户端使用全文件 SHA 的 CAS 与隔离锁，将自己的 active 参数文件逐字恢复。该事件执行成功、完整结果已读回独立校验；没有新 Actor、DP、训练、拟合或 HIA 科学执行。

这是一项**已有原生接口上的 research client 集成资格**。它没有改变生产 MCP 服务，没有在 Pocket4 应用候选，也没有把 A 的语义程序补丁或 LP 的 F64 参数伪装成 F32 tensor patch。

证据：[RESULT.json](RESULT.json)、[INDEPENDENT_BYTE_AUDIT.json](INDEPENDENT_BYTE_AUDIT.json)、[ACTUAL_TOOL_CONTRACTS.json](ACTUAL_TOOL_CONTRACTS.json)、[JOURNAL.jsonl](JOURNAL.jsonl)。

## 把三种结论分开

实际 A 的数值结果 SHA 为 `47520b7aacd3d44ce4e558641c4fd9ed0ca420a449b40eae0c51439fc4d2da30`；独立 semantic177 科学结果 SHA 为 `462d6c7662d2fa134baca767bb4c6042dbd075b7d5b5eb506b205a7d01cf7d00`，冻结科学协议 SHA 为 `49d0b2e009d142420d3d3b22d4ddf5cd05945fd566c813a16bfdfbe9fdf74737`。绑定的是 177 world、76,984 state 与同一 E6 父 checkpoint；未重新计算科学结果。

| 结论 | 实际 A |
| --- | --- |
| 已有原生数值资格 | true：完整 research v9 Q 置换已验证全部原字与动作 |
| 双 law 科学质量门槛 | false：independent 4 个负根、660 个负状态 |
| 已定价的正 NDU 净收益 | false：成本未定价，不把 unknown 当作零 |
| 对普通 live v8 ABI 的兼容 | false：本证据绑定的是 v9 borrowed-bytes 完整 Q 程序 |
| production admission | false |

实际 A 的四项拒绝原因分别为 `CORE_SCHEMA_UNSUPPORTED`、`ENTRY_ABI_UNSUPPORTED`、`INDEPENDENT_REGRESSION`、`NDU_UNPRICED`。后续另行验证的 v8 标量 selector 是缩小后的 action-only 接口，不能替换本记录绑定的完整 Q 程序身份。详见 [A_EVIDENCE_BINDING.json](A_EVIDENCE_BINDING.json)、[A_ADMISSION_DECISION.json](A_ADMISSION_DECISION.json)。

## 可复用的验收合同

[admission.py](admission.py) 只接受明确 schema 和精确字段集合。它检查 canonical u64 generation、同一 epoch、父工件与候选身份、数值回执和科学回执的绑定、两个 law 是否齐全、根与状态计数是否有效、任何负收益状态/根、正根收益，以及实际成本和正净收益。JSON 重复字段与 NaN/Infinity 直接拒绝；bool 不当作整数计数；精确收益使用规范 Fraction 字符串。

只有这些条件全部满足时才返回 `eligible_for_review=true`。即使是合成的正控制，`production_admission` 和 `server_authority_granted` 仍固定为 false。此客户端不负责把自报 JSON 转化为服务端可信证据。

22 个有限结构/身份/成本反例控制及 3 个非法 JSON 控制已通过；它们是验证器控制数据，不是模型实验。完整控制保存在 private archive，精简结果为 [COUNTERFACTUAL_CONTROLS_SUMMARY.json](COUNTERFACTUAL_CONTROLS_SUMMARY.json)。

## 真实接口事务

执行入口为 desktop 上已存在的 `hepta-runtime 0.1.0`，63,676,760 B，SHA256：

`de1c731ef7999c0ea2e253f6f15318557fe3228cf0c0f84fe33eaa0d89128c92`

本事件直接打开并核验该二进制，再通过同一打开的 inode 执行。该二进制的源码 commit 没有单独证明，因此不声称它等同于最新源码构建。创建的是自有隔离 workspace/config；唯一 hosts 项为禁止执行的 unused host，没有启动远程 worker、GPU 或外部模型服务。现有 H 控制器的目录接口因非 Linux 拒绝，原失败回执保留；没有改控制器配置绕开该限制。

真实 `tools/list` 发布合同确认 patch 只支持 1…1024 个 F32/F16/BF16 原字元素修改，要求完整 source SHA 与 prior bytes；源文件不变。restore 根据 artifact ID 创建另一个逆补丁工件，并验证完整父 SHA，也不覆盖源或候选。

一次真实事务如下：

1. 80 B safetensors 夹具的系数 [1,−3] 经原生 MCP 改为 [2,−3]，恰有 2 个字节改变。父 SHA `f7ede95a986b715826882dbe598d57f28cc1408b6bac2ba80858eab92bb65a05`，候选 SHA `c78707ec5049771ef7473b506123e6476cdab705199c659446fb0fc74af017f5`。
2. 客户端只把候选放入自己的隔离 active 文件，记录 generation 0→1。
3. 故意尝试把真实 A 的回执绑定到这个无关夹具。数值父/候选、科学父/候选、NDU 候选及未定价成本六项拒绝全部触发；没有把 A 的科学证明挪作夹具的质量证明。
4. 真实 `weight_artifact_restore` 返回独立逆补丁工件。客户端核对全部 80 B 后原子恢复 active 文件，记录 generation 2。
5. 原 source、保留的候选及恢复工件均逐字核验。MCP 子进程正常 exit0，无强制终止，stdout 线程已 join。

原生 patch artifact 为 `wa1_fdf6d78f881b73b658d1f78f794c78fa5b6efa5771efbc73fdf46114ec964ac7`；restore artifact 为 `wa1_9407456112c84ec031b86c9421273a1e88635cd5975e8fa5006f07b4aae7c0cc`。唯一作业 `desktop:1a299eae848-d253-5263` 已 terminal publication confirmed，exit0。客户端 CPU 约 0.306 s，wall 约 0.795 s；这不代表模型性能或完整 NDU 成本。

完整 remote 包 158,654 B、36 个成员、SHA256 `458029b819b5df6e8375b31ab9d330383607d770ed33dd28c1d54cf65fde21f4` 已通过固定版本的 H binary_read 回收，35 个 manifest 文件、10 个冻结源/输入文件与原字工件全部独立核对。

## 还需要的服务端接口

本次关闭了“已有原生 patch/restore 与科学拒绝客户端从未真正连通”的机制缺口。客户端的 generation/epoch 与隔离 active 文件锁不是生产服务的授权注册表；当前原生接口不会因为用户绕过本客户端就自动强制执行外部科学门槛。

真正服务端闭环仍需要：可信、完整且不可错绑的数值/科学/成本证据注册；服务端 generation/epoch CAS；双 law 与已定价 NDU 的强制验收；F64 与语义程序候选的正式支持；live borrowed-bytes 的完整 Q 写回；以及有资格的生产切换/恢复事务。A 与 LP 目前均因既有科学失败被拒绝。本目录不宣称这些剩余项已关闭。

冻结协议为 [PROTOCOL.json](PROTOCOL.json)，SHA256 `7976737b755ebbb6e4b976496e38cd6e273473033b01f355d76be5cd923fb8e6`。驱动 [run_native_mcp.py](run_native_mcp.py) 的源和所有输入在执行前已固定；保留单次执行锁、完整 MCP transcript 和独立读回证据。

