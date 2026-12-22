# Pocket4 真实 9,988B adapter 的原生模型事务往返
日期：2026-12-21。状态：隔离实际张量事务功能通过；模型质量未评估；拒绝生产采用。

## 已完成的实际事件
在 desktop 已有隔离 HeptaRuntime 的正式 admitted root 下，新建 pocket4_roundtrip_v1 子目录，复制已完整 SHA 核验的 Pocket4 当前 child adapter 与其谱系 parent。原 runtime-config.json、允许根和运行时二进制保持原字，没有扩大访问范围。事件仅启动该隔离 MCP 子进程，未访问或修改生产 active，未启动模型 worker、GPU 或训练。

冻结后一次执行完成 11 次正式模型工具调用：

| 正式入口 | 次数 | 实际核验 |
| --- | ---: | --- |
| rea_inspect_model | 2 | 两个实际文件的完整 SHA、目录、F32 tensor 描述 |
| rea_read_model | 2 | child 与谱系 parent 的同一 W3 word |
| rea_model_session_open | 1 | child 的 owner/policy 绑定原生 immutable snapshot |
| rea_model_session_query | 1 | snapshot 的 6 tensor 目录，无重解析/无 payload 读取 |
| rea_model_session_read | 3 | 4B word，以及补丁前后两次完整 9,988B snapshot |
| weight_artifact_patch | 1 | 新建单 F32 word 参数工件；源文件不变 |
| weight_artifact_restore | 1 | 按记录的逆补丁新建恢复工件，完整 9,988B 相等 |

独立审计读取完整 JSON-RPC 转录，核对每个请求、每个回应与保存的工具 receipt，并逐字比较 source、snapshot、candidate、native restored 和 isolated active。没有重复执行模型工具或模型 forward。

## 参数与文件身份
本次 transaction parent 是当前 child 的完整 9,988B 文件，SHA：
94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0

replacement word 的来源是实际 9,572B 谱系 parent，SHA：
52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73

选定实际 tensor 为 model.scorer.3.B，F32，shape [1,1]，flattened index 0。child 原 little-endian word 为 5107e93b；替换为谱系 parent 同 word 的 f75d813a。原生解析器确认 child 的绝对文件 offset 为 9984。候选只有字节 9984、9985、9986、9987 发生变化，其余 9984 个字节完全保留；完整 candidate SHA：
2e8d86f031e08ac0f4a12e134e01d289565909834942ac0dfdef2f5206af6312

逆补丁完整恢复的是当前 9,988B child，SHA 回到 94a8…；没有声称重建 9,572B 谱系 parent。隔离 active 通过锁、完整 SHA CAS、原子文件替换与目录 fsync 记录代际 0→1→2。源 child 和谱系 parent 均未变化，已发布 candidate artifact 仍保留。

## 实际 receipt
- session：rms1_24a7d29a90f70b7225c80d3cb3e9359922f7a543260329b2e35ac190d5ec430e
- native patch：wa1_2c97c0ef67e6d2d5a4c60012db30915aee6434eb49ba34f844fe4cc9631d21a6
- native restore：wa1_35a8d0b05bc52fb470f9795d0f9d1d12326159e875b683194b1d588c3aa2a216
- H event job：desktop / 1a29a2c9c95-d253-583f，durable terminal succeeded，exit0，完整输出已确认。
- 源协议 SHA：8315c079bb37b2a7d359879af93a4d63045dddbabde2937e4697b0cd5908dd3e
- run_once.py SHA：b0cc273717b56746718d64fb362715ddb33e317999e5ffde597ef30d33f0fe87
- mcp_client.py SHA：f17c61f970f34b7dd868a769d778e5844dc1dda782b61dfbab0ac82ff4c89e55
- RESULT.json SHA：0fd65ad8ddfda6879d2c6c80b0fd8fe6aea9b1d00934006411f8b3f5e06de6dd
- INDEPENDENT_AUDIT.json SHA：c57f52d058ad74c2330a55ee145de8bf609538d324a8d2ab4b1e7c51dc46f1ee

既有 63,676,760B 二进制 SHA de1c731ef7999c0ea2e253f6f15318557fe3228cf0c0f84fe33eaa0d89128c92；以只读 descriptor 全文件哈希后通过该 descriptor 启动，未重新编译。该二进制的构建源 commit 未独立 attestation，报告保留 source_commit_attested=false。源码目录用于核对返回契约，不冒充构建来源证明。

既有配置 SHA ecdcd136b0f37e1163053b467cac1ab67b46543f438dc9c0e7bfef5ed62147ac，前后完整相同。原有限定 root /tmp/wsp0b80-runtime-admission-20261221-v1；源模型位于其新子目录 inputs，未将 runtime state 文件当作 snapshot 源。工具 owner 和 policy 由原 MCP 服务器给出，没有 caller-selected 身份覆盖。

## 拒绝、回滚与科学边界
候选 staged 后保存完整绑定 candidate/transaction-parent/generation/epoch 的拒绝记录。原因是 MECHANISM_ONLY_NO_SCIENTIFIC_QUALIFICATION 与 NDU_PRICING_UNAVAILABLE。随后通过正式原生逆补丁恢复隔离文件。没有把既有 Hepta Neuron A/LP 的科学证据错绑到这个实际 adapter，也没有把 552 行尾部验证的结论用于本事务。

这是显式客户端协调的拒绝与 rollback；服务器的 weight_artifact_patch/restore 保证数据工件机制，未新增服务器科学质量门。0 forward、0 Actor、0 DP、0 fit、0 hia_evaluate、0 adopt。参数值来自实际谱系父模型，不由这次评估拟合，但这种来源也不保证模型能力提升。当前事件不提供收益、胜率、训练节省或生产 readiness 结论。

实际 wall=2232566828 ns；Python 客户端 CPU=314578924 ns；这些不是完整进程树/外部价格账。没有 NDU 定价，不能当作净收益证明。独立审计仅读现存字节与转录，wall=34215162 ns，0 新运行时模型工具调用。

前期两个操作性失败亦保留：首次 rg 调用未使用绝对路径，被 H 拒绝；两次 create-only binary_write 因自己的 inputs 目录尚未创建被拒绝。之后仅创建该已允许 root 内的新目录并使用公布的绝对 executable，没有修改权限配置；当时 patch/restore 调用均为 0。

完整 private Library 包保留实际 adapter 副本、native candidate/restored、完整 snapshot 内容、JSON-RPC 转录、每步 receipt、协议和源代码。Git 公开研究目录只存源、协议、摘要、metadata/单 word 证明和审计；完整权重与包含其全字节的 snapshot 转录保留在私有归档。
