# Agent 直接提交 HIA 改写并取回 ARM64 对象

这个可选的本地 MCP 服务连接 [HIA 编写的前端与直接后端](https://github.com/TrillionniumFoundation/Hepta/tree/e26c470be7857d846cbe9c12ecc453e1ac1d868f/experiments/hia_portable_word)。前端读取规范 v2 文本，后端产生对象。Agent 自行决定提出何种改写，服务不会替它优化或发布。调用方保存原始规格并核对回执。服务启动时只运行本地固定的 X 或 FRAMES 引导工具，以及由它们重建且经过摘要核对的 HIA 前端与后端。没有远程命令、设备访问、安装或执行产物的工具。

## 用法

在 Linux x86-64 上准备可信的上述 Hepta 检出。ROOT 指该检出的根目录。P 使用 Python 3.12、MCP SDK 1.29.0、Z3 4.15.4 和 Hepta 原有依赖。X 及 FRAMES 的来源与摘要见 [Hepta 生成工具说明](https://github.com/TrillionniumFoundation/Hepta/blob/e26c470be7857d846cbe9c12ecc453e1ac1d868f/experiments/hia_portable_agent/CONTEXT_PRODUCTS.md)。启动服务只需其中一个。临时目录须允许执行已核对的本机工具。以当前目录为工作目录，在 MCP 客户端配置下列 stdio 命令。

```sh
"$P" -IB word_service.py --hepta "$ROOT" --compiler "$FRAMES"
```

| 工具 | 参数和结果 |
|---|---|
| hia_word_guide | 传入空对象，获得四份 HIA 源码、五个目标和一个完整示例 |
| hia_word_plan | 传入 original、proposal 和 target。原文与提案相同时直接汇编。返回两份程序的身份、机器码尺寸和 plan_key。尚未检查等价性 |
| hia_word_build | 增加上步的 plan_key。用提案生成对象，分别按提案和原始 Core 检查同一份返回对象。两条反例查询都必须为 UNSAT |
| hia_word_check | 在构建参数上增加整个 product。服务重新构建并比较对象与回执，客户也应独立核对 Base64 解码后的对象长度和 SHA-256 |

仅接受一个导出函数，单个 start 块，最多六个参数、64 条操作和九个同时存活的寄存器值。使用 u8、u32、u64，内部允许比较布尔值。除数、移位和窄化需能证明不触发陷阱。目标有 Android、macOS、iOS、iOS 模拟器和 Windows ARM64。保留示例的精确换行和缩进。

## 已跑通的往返

```sh
"$P" -IB word_trial.py "$ROOT" "$X" "$FRAMES" | cmp - trial.json
```

[四次独立 SDK 会话](trial.json)各含 114 次调用，81 次通过，33 次预期拒绝。每次都核对 20 份已知对象，并重复生成。去掉一次冗余的加零运算后，weighted 的代码段从 228 字节变为 188 字节。将灰度程序的舍入常数从 32,640 改成 32,639 时，按新的规格建造可通过，按原始规格却必须拒绝。错误的目标、变更的证据和不可用的安装方法也有对照。测试最后一个方法时 SDK 可能向标准错误输出警告。

第一次试验发现同一公式在同一进程两次打印时带有不同的内部节点编号。现使用具名输入和明确的 QF_BV 断言，实际求解的查询与回执摘要一致。保留完整对象和回执的比较。每项求解限时 15 秒，遇到未知或异常应保留原实现。

## 能保证什么

对每个受支持函数，比较的是模型中任意初始整数寄存器、潜在陷阱以及整个 x0 返回值。服务仍依赖 Hepta 的宿主 Core 验证、对照发射器、格式读取器、指令模型、Python 和 Z3。将请求的两份文本一起改错仍可能得到一致的对象，调用者需要维护独立的原始规格。这些检查没有覆盖最终链接和装载，也没有测量吞吐、功耗或设备兼容性。不得仅凭本试验自动启用新产物。
