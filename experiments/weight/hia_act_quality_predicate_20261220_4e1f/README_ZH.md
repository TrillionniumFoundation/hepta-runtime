# ACT 质量判断的 HIA 原生谓词

已写成 primitive HIA v8，直接生成 Linux x86-64 共享库，并完成独立 supplied-ELF 的全输入模型验证及 20 次真实原生调用。真实旧 ACT 缓存对应输入 `(0,40,0,40,40,7)`，返回 **0：拒绝**。这一函数执行质量判定的整数部分；模型前向、原预算和保护输入事实由外部验证器提供。后续 native consumer 有独立执行身份。

## 函数与数学语义

`act_quality_gate(c_wrong, c_escalate, b_wrong, b_escalate, n, guards)` 接受六个 u32，返回一个 u32。c/b 分别指候选和原基线；wrong 是错误接受数，escalate 是升级数，其余为正确接受。n 是同一批非空标签数量，范围 1..1,000,000。

原成本为正确接受 0、错误接受 3、升级 1/2。相同 n 下比较均值等价于比较整数 `cost2 = 6 * wrong + escalate`。计数有效、guards 精确为 7 且候选 cost2 严格较小时返回 1；返回 0 表示拒绝，2 表示计数无效。返回 1 只允许隔离研究产物保留，不授予在线模型或交易权限。

调用方先验证 guards 的三个事实：输入/候选身份与同批数据绑定、原完整逐层及全局预算通过、64 个保护输出字不变。HIA 接收这三个事实的位编码，不自行认证模型或重新做 Torch 前向。

源码先检查 n 的正值和上限，再检查 wrong<=n，最后以 escalate<=n-wrong 检查计数域，避免验证计数时无符号加法溢出。有效域内 `6*wrong+escalate<=6*n<=6,000,000<2^32`；源码用三次检查加法构造 6*wrong。所有有效输入的整数计算精确，无效输入在相应算术之前返回 2。相同正样本数使交叉相乘和浮点除法均不需要。

## 独立机器验证与实际执行

校验器消费原事件已留存的 canonical Core、object 和最终 ELF。它没有重新生成二进制，独立验证过程也没有导入 producer 的 program_native、machine_x64 或 machine_elf 模块。使用 Z3 4.15.4，Python 绑定与实际共享库 hash 均由原校验器记录。

| 独立义务 | 实际结果 |
|---|---|
| 调用方条件非空 | SAT |
| 机器内存访问可能超出声明边界 | UNSAT |
| 栈对齐或保存寄存器约定可能违反 | UNSAT |
| 某个输入可能缺少终结模型结果 | UNSAT |
| Core 与最终映像的返回/abort/调用方字节可能不一致 | UNSAT |

20 个冻结原生调用覆盖实际拒绝输入、严格改善、成本相等、成本恶化、缺少 guards、空样本、超样本上限、非法计数和 u32 极值。全部与冻结预期以及独立 Python 整数公式一致；没有神经模型、优化器、权重 owner 或线上服务调用。

## 执行与依赖历史

初次事件成功构建最终 ELF；独立校验器读取完整源身份时发现缺少扩展依赖，1.404097 秒停止，尚无 SMT 查询或原生函数调用。失败保留在 FIRST_DEPENDENCY_FAILURE.json，原源代码、object、ELF 和失败协议保持原身份。

随后从同一 Hepta commit `0ff780faf809fc111aaa89a6531c34a2171e429a` 补全校验源清单，在不同目录保留完整 80 文件环境。R2 独立消费原 object/ELF，没有重新构建或修改候选。R2 总墙钟约 2.417525 秒、CPU 2.372638 秒、峰值 RSS 80,404 KiB；独立校验约 2.194767 秒，之后实际调用 20 次。两个本地事件合计约 3.821622 秒；源码获取、依赖安装、工具调解和 Agent 推理是另外的准备成本，没有计作零。

原 MCP 只请求过源码留存，观测结果 unknown；没有发送 context、candidate、emit、evaluate 或 adopt。一次远端编译器只读探查的原未知启动已封住未来执行，历史仍未知。上面的本地编译与消费各有明确身份，原未知请求没有被重命名重放成成功记录。

## 复现与范围

公开文件包含源码、canonical Core、两个冻结执行协议、原构建摘要、完整模型验证报告、五个 SMT 查询及结果和 20 个实际调用结果。私包保全原 object/ELF、原 52 文件编译器及补全后的 80 文件校验环境、实际 solver 和原失败事件。

要独立消费已保存二进制，在新目录放置私包里的 public、compiler_closure_complete_r2、solver_dependency 和 native_result；保留路径关系，不复制已有 retained_validation_r2 输出目录。然后执行：

```sh
python -B public/qualify_retained_quality.py --root "$PWD" --protocol-sha256 d8713ae54f8bab1e64a23af78337674d308ad3c48e81e4e5ab847f908bfb3007
```

要求兼容的 Linux x86-64/System V 加载环境。全部输入在调用前后逐 hash 检查，输出目录独立新建。重新生成另一二进制属于新的构建事件，需要保留它自己的身份和结果。

“全输入”限定于报告声明的独立 Core/x86/ELF 模型和调用方/加载器假设。Python 校验器、Z3、完整硬件 ISA 对应、并发/信号/故障、整个 HIA 语言和模型统计质量的证明范围分别保留。当前 ACT 候选没有因这项软件验证而获得质量晋升。
