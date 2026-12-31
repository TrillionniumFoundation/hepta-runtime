# HeptaRuntime HIA 原生 FP64 权重生成桥：已执行结果

本目录记录一次已完成的离线原生权重生成实验。四个冻结的 HCSN CURRENT checkpoint 中，各取 `speech.decoder.2.weight` 与 `speech.decoder.2.bias` 的原始 FP64 位；对阶段 C 已选定的三个标量候选逐词调用已通过资格的 HIA 整数 ELF，得到 12 个完整参数工件。所有工件与阶段 C 在真实模型上写回、完整回放和恢复过的参数文件逐字节相同。

**执行通过：** `COMPLETED_ALL_NATIVE_ARTIFACTS`。新程序没有运行 Predictor、没有计算梯度、没有修改任何原 checkpoint。阶段 D 单独消费这些原生生成的文件，进行完整模型的质量和恢复验证。

## 实际工作量

| 项目 | 观测值 |
|---|---:|
| CURRENT 只读载入 | 4 |
| 原生权重 scale 调用 | 3,194,880 |
| 原生 scalar admission 调用 | 12 |
| 完整候选文件 | 12 |
| 每候选 FP64 words | 266,240 |
| 每候选 bytes | 2,129,920 |
| 全部私有工件 bytes | 25,559,040 |
| 块日志事件 | 1,560 |
| 墙钟秒数 | 6.918404280004324 |
| CPU 秒数 | 4.840703132 |
| cgroup 内存峰值 bytes | 298,606,592 |
| 新模型 forward / 梯度 / 原 checkpoint 写入 | 0 / 0 / 0 |

四臂按 `original_mean`、`original_ndu`、`context_mean`、`context_ndu` 固定顺序执行。每臂依次执行 `direct_B`、`projected_gradient_512`、`zero_endpoint`，包括零端点全部逐词计算，没有候选去重。每个文件先按 C 既定布局存放 W 的 2,097,152 bytes，随后存放 bias 的 32,768 bytes。

## 身份绑定与独立核对

- 执行源 `native_bridge.py`：SHA256 `34ba8715f5aed23be577f79c8e5f3395f297e112b1a9df8347dda0138b51aa3f`。执行前 root 独立阅读完整代码并通过 AST 审查，具体结论见 `IMPLEMENTATION_REVIEW_ZH.md`。
- 冻结协议 `PROTOCOL.declared.public.json`：SHA256 `f60cf14145560fe9b5b127100c4e27baf5d3a9181f87ddae84681202dec5a330`。
- 已完成结果 `RESULT.original.json`：14,222 bytes；SHA256 `830efc7bb9fba93ba14fdbf382e9cc29639c4e0167ea1388bdcd194aac48abb3`。
- 块日志 `PROGRESS.original.ndjson`：308,716 bytes；SHA256 `2ffb05f4bff96e0a98d2d8a52256f4107ec2e27ef1eddb719eb8d4674545a9d1`。
- 资格通过 ELF：18,000 bytes；SHA256 `8290f9c003941a1c11684c3de078f6ce43948bed8e9f902d6abed5ac49db8e8b`。
- 来源阶段 C RESULT：201,173 bytes；SHA256 `99228ee260d9053a4627190ff0458946155fe0b302feec7f9469aa8d5fd817bf`。

11 个部署文件经 create-only 上传后，全部做独立 `file_info` 长度与 SHA 读回。执行以单一固定 idempotency key 派发；远端 job `1a2c795f1ad-49c7-24244` 已 exit 0、durable complete，stderr 为 0。完成后 12 个权重工件再次逐一独立核对完整文件 SHA、长度、单链接与 0600 权限。

`audit_completed_bridge.py` 只读分析原结果、完整块日志、冻结声明和主机读回收据；验证 780 个连续的 4096-word 块、每块派发/返回配对、3,194,880 累积调用计数、12 个 C 候选的 k、generation、布局与 hash 一一一致。结果 `COMPLETED_READBACK_REVIEW.json` 为 `PASSED`。该复核没有重复调用 ELF 或载入 checkpoint。

## 资格复核与数学边界

本实验之前的资格共有 4,704 对输入、9,408 次 ABI、14 次主机传输类型拒绝、18,816 条事件。`audit_qualification.py` 没有重复 ABI：它使用独立的精确有理数邻接表示值中点区间，对已保存日志中 4,640 个有效域输出检查 RNE、ties-to-even 与符号；对 64 个无效域输入检查固定 sentinel。其结果为 `QUALIFICATION_INDEPENDENT_REVIEW.json`，状态 `PASSED`。没有逐个主机类型拒绝日志的部分，只能由 runner 源和终态数量核对，报告已明确区分。

HIA 内核使用整数与位运算实现有限 FP64 权重乘 `k∈[0,1]` 的精确舍入，包括正负零、次正规数、半值偶数舍入。桥中的 Python/Torch 只负责固定 checkpoint 的受限载入、身份核对、二进制布局和调用原生 ABI。未声称整个模型、数据加载器或 Predictor 已由 HIA 实现；未声称有全输入机器验证证明。

本离线程序未修改 MCP patch 的 1024 元素限制，没有分片调用该 API。其 4096-word 块只是隔离生成程序自身的持久化日志单位。块日志不构成每一次 native 调用的独立持久化收据；本地复核没有再次下载 25 MB 权重来重算每个块 hash，完整文件身份已由主机独立读回核对。

## 后续消费

私有执行目录由原协议绑定。公开协议投影移除了绝对路径，原始协议由授权操作者持有。

完整生成工件位于该目录的 `output/private/<arm>.<method>.f64le`。阶段 D 必须先绑定本次完整 RESULT SHA，确认成功状态和所有候选一致性，再在隔离 Predictor 上装载这些确切字节、评估、按原字节恢复并验证恢复回放。桥本身仅建立原生参数生成与实际候选的等价性，不新增模型质量、泛化能力或生产交易收益主张。

公开 saved-log 审查脚本需要授权的原协议、Stage A 输入绑定、Stage C 原结果及私有主机读回收据；这些依赖未放入公开目录。压缩块日志解压后恢复原字节。
