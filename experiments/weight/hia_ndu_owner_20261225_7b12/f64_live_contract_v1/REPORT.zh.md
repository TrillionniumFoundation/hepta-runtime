# 原生 F64 权重文件接口：源码与已连接控制端

固定源码版本 `hepta-runtime@4e0225bf4d426743ee800189d326e4d68fed0a59` 已在 `src/mcp/weight_tensor.rs` 中支持 F64。该路径校验完整 8 字节原值和新值，用指数位判断有限数，并保留原始位模式；它不经 F32 转换。`src/mcp/weight_artifact.rs` 的发布函数明确要求 Linux。

当前连接暴露的 `weight_artifact_patch` 工具说明仍列出 F32/F16/BF16。本次准备了一个 144 字节、两个 F64 元素的合成 safetensors 文件和确定的一字节修改，用于区分源码能力与已部署接口能力。固定流程首先创建独立测试目录。

实际目录请求返回 `INVALID_ARGUMENT: Scoped directory creation currently requires Linux`。流程在此停止，未创建源文件，未调用模型检查、权重编辑或回滚，没有推理、梯度、真实 checkpoint 访问或生产更改。该结果证明当前所调用的目录功能受到平台限制；它不是对已部署 F64 编辑函数的成功或失败验证，因为该阶段尚未执行。

后续需在明确配置的 Linux 后端上绑定实际源码、二进制和执行配置，完成原始字节、候选字节、原文件不变与逆向恢复的资格验证。现有 `weight_artifact_patch` 请求没有 `host` 参数，不能把远端 Linux 的离线成功写成当前控制端已经具备同一能力。HIA 内核资格也不能替代文件发布层的验证。

公开材料包含固定输入、协议、预期文件、原始拒绝响应与结果记录。所有输入均为合成值；没有模型质量结论。

