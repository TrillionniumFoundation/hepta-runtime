# HIA 原生 FP64 权重生成桥：执行前审查

执行源：`native_bridge.py`，24,318 bytes，SHA256 `34ba8715f5aed23be577f79c8e5f3395f297e112b1a9df8347dda0138b51aa3f`。

## 独立审查

`/root` 独立阅读完整源代码并通过 AST 检查。审查结论：未发现阻断问题。四个 CURRENT 文件 2.84 / 3.60 MB 及解释器 8,020,928 bytes 均在固定 8 MiB 输入限制内；描述符绑定 ELF 加载、资格与源文件绑定、候选全长校验、逐块及整文件比较、四次只读 CURRENT 加载、3,194,880 次 scale 调用、带符号零、原输入前后不变校验相互一致。此记录转录父代理明确给出的审查结论，不将其视为全输入机器证明。

实现代理另行对本地已完成 C 结果做无 ABI、无 checkpoint 加载的结构检查：四臂顺序与 generation、全部原 speech 参数 ID、12 个候选精确 k_hex / 有理数对应、布局字节数和文件名、非选中参数不变、C 完整恢复标志均匹配。AST 检查通过。

## 冻结工作量与边界

- 原件：四个固定 CURRENT 只读；仅在隔离内存中 `torch.load(weights_only=True)` 提取所有原参数标识和 `speech.decoder.2` W/b 原始位。
- 每候选 W 为 4096×64 个 FP64，bias 为 4096 个 FP64，合计 266,240 words / 2,129,920 bytes。
- 三种既定方法为 `direct_B`、`projected_gradient_512`、`zero_endpoint`。每种方法都单独调用同一已通过资格的 HIA ELF；包括零端点，不去重、不复用 C 文件作为生成数据。
- 新调用总计 3,194,880 次 `weight_f64_scale_rne` 和 12 次 `weight_f64_scale_admit`。与此前资格的 9,408 次 ABI 完全分开计数。
- 输出 12 个原生生成的 f64le 文件共 25,559,040 bytes；每个 4096-word 块与 C 固定文件逐字节对齐，再对全文件进行读回、SHA 和完整字节比较。
- 1,560 条持久化块事件，最多记录块级派发/返回和累积计数；不声称有每次 native 调用的独立持久化收据。
- 1 CPU，CPU 0，nice 15，2 GiB 内存，内部 180 秒、外部 210 秒；无 GPU、无 Predictor、无 forward、无梯度、无新质量判断、无原 checkpoint 写入。
- 未更改 MCP patch 1024 元素上限，未通过分片调用绕过该合同；这是独立离线生成桥。
- 任何失败保留部分输出和日志，失败结果不可由 D 消费，不自动修改阈值或重新执行科学矩阵。

## 下一阶段消费合同

仅 `COMPLETED_ALL_NATIVE_ARTIFACTS`、完整矩阵及全部原件身份检查通过时，D 才可绑定桥 RESULT 的完整 SHA 并消费 `output/private/<arm>.<method>.f64le`。桥不产生模型质量证据。D 必须在完整 Predictor 中装载这些字节，检查全部参数身份，评估预先冻结的评价集并按原字节自动恢复，再次验证完整回放一致。
