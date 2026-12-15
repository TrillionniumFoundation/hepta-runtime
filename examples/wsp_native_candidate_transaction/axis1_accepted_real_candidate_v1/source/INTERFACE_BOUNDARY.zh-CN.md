# 当前原生接口与本研究事务的分工

以下工具接口来自本轮实际可见工具描述，原文封存在 CURRENT_WEIGHT_TOOL_DESCRIPTIONS.json；本轮没有调用这些 weight/REA 工具。接口已暴露不等于本研究 F64流水线已经通过该接口执行。

| 部件 | 实际类型和范围 | 与本包的关系 |
|---|---|---|
| h_weight_artifact_patch | Rust；完整 safetensors 文件SHA；一个F32/F16/BF16 tensor的1–1024个精确element-byte替换；最多2GiB流式；原文件不动；私有候选和逆patch共同保留 | 当前合法生产能力已存在，但不支持本包JSON gzip/F64物理头，不调用它来冒充同路径资格 |
| h_weight_artifact_restore | Rust；按已验证私有artifact ID创建新恢复件，完整SHA必须等于父承诺；不覆盖原件/候选 | 与本包“独立返回父本”目的相近；本包恢复仍由已资格HIA word patch加主机原gzip复制完成 |
| h_weight_linear_forward | Rust；F32单层Linear，顺序有限F32累加；≤64行、4096维、1048576权重、16777216乘加对 | 不是原Actor的NumPy F64 BLAS 4×48头或完整85→48→4模型；不能用它的结果替代已有实际Actor语义 |
| h_rea_inspect_artifact | Rust-only本地header/SHA预览；ELF/PE/Mach-O/WASM/GGUF/safetensors/ZIP部分覆盖；明确NON-REA | 不是反编译、签名验证或REA6.8.0等价；本包不声称GPT已读懂任意神经电路 |
| 本包HIA wsptxv1_f4 | 800字节控制state，768字节事件，17项不透明SHA绑定；原105536B实际image | 已有真实资格和故障恢复证据；这次只是新known-accept-and-restore事务源，尚待根审执行 |
| 本包WSP18 wsp18_patch_f0 | 196个F64词参数视图，old/new词级CAS式patch检查，实际27632Bimage | 计划两次调用实际改1词/逆1词；不是safetensors容器编辑器 |
| 本包Axis1Owner | Python标准库，完整字节身份、历史source/profile/执行链、保留forward等字节与exact根风险聚合 | HIA消费其绑定的结果；质量谓词仍由此主机模块负责，没有把其数学验证迁入HIA |

## 接线结论

这条可执行路径是隔离研究owner直接使用现有HIA控制器和patch镜像，复用真实已完成科学证据。正式Rust safetensors工具与HIA研究状态机并存。当前不能声称MCP入口已经使用wsptxv1_f4，也不能声称所有已注册Rust weight接口已迁移到HIA。是否将控制状态机接入正式owner、如何绑定可变generation/writer fence、如何承诺F64与F32/F16/BF16 profile，仍需独立正式接口合同和实际资格。

本任务刻意不改变服务模型、模型缓存ID、generation、撤销水位、注册表、已有profile或候选选择。一次成功的研究回滚只证明该固定输入/固定owner/固定机器码组合的证据链与恢复，不能扩大为生产部署通过。
