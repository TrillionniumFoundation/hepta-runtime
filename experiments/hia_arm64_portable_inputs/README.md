# 七个 Runtime 原文入口的内存预检

[逐例记录](receipts.jsonl)覆盖七份固定的 HIA v1 原文，共 63 次解释调用，含 24 个有效样例、2 个重复状态对照、37 个长度或容量拒绝。结果出自 V8 中的受限解释器。**未执行打包结果，原生台账新增 0 条。** 目录名沿用相邻实验，本轮没有原生 ARM64 测量。

[汇总](summary.json)中的七份原文在 hepta-runtime 的 [27536d0](https://github.com/TrillionniumFoundation/hepta-runtime/tree/27536d056f1e61517b6e3a02358461c034c149f6) 和 [00beba8](https://github.com/TrillionniumFoundation/hepta-runtime/tree/00beba8e0175f25f996bf0e9d11d2a1681c4911d) 上逐字节相同。下标沿用 [Hepta 的 346 条清单](https://github.com/TrillionniumFoundation/Hepta/blob/71b13076e273d9f419695dfc1b748641e13e9088/experiments/hia_runtime_large_formats/remaining.jsonl)。七条均属 control-only，未包含 367、491 或 612。该清单与原生执行记录保持原状。

## 离线复验

在包含本实验的 hepta-runtime 根目录使用 Node.js 20 或更新版本。只需内置文件读取和 SHA-256 支持。默认重算两份证据并逐字节比较。第二条命令还核对 Hepta 的清单摘要、去重计数和七条原始路径。HEPTA 指上述 Hepta 检出。

```sh
node experiments/hia_arm64_portable_inputs/check.mjs
node experiments/hia_arm64_portable_inputs/check.mjs \
  --prior "$HEPTA/experiments/hia_runtime_large_formats/remaining.jsonl"
```

复验器只读文件，不创建可执行文件。封存时使用 V8 内存环境提供源码和摘要函数，执行了预检与[指令对照](checks.mjs)，没有启动 Node.js 进程。可直接使用 [preflight](preflight.mjs) 的同步接口，传入只读文本函数和接受字符串或 Uint8Array 视图的 SHA-256 函数。摘要按十六进制小写返回。所有源文件必须与清单一致，换行使用 LF。

## 验证了什么

| 下标 | 有效样例 | 核对范围 |
| --- | ---: | --- |
| 270 | 3 | 十四段数据的长度表和连续正文，改变区段次序与长度 |
| 285、774 | 各 4 | 当前及历史打包器接收相同帧，核对模块描述、对齐、位置和填充。两版正文相同，起始位置差 160 字节 |
| 540 | 6 | 以独立 Map 模拟整型和字符串键。八次状态变化覆盖替换及重复删除，两次重复请求仅作对照。每次比较全部 192 字节回包和 4 KiB 状态 |
| 605 | 3 | 十七段数据的对齐、工作区偏移和引用表 |
| 671、664 | 各 2 | 两种多段字母数据。每次将 671 返回的 856,378 字节直接作为 664 的第四段，核对 1,648,234 字节成品 |

另一路串联将 540 的八份实际回包分别交给 285 与 774。540 只更新内存键表，未启动任务。671 和 664 的合成数据不具备原生产组件的行为。没有接入真实服务，也未验证真实部署。

[格式判据](fixtures.mjs)把每份成功返回按区间逐一核对，检查 ELF64 头、动态区域、载荷、空隙、尾部保护值和工作区。固定内嵌区域的摘要来自另一份解释实现，只用于回归比对。没有证明其内部指令语义。短输入和容量不足分别检查返回字、零输出以及应当保留的先前偏移。每条记录包含输入、初始与最终状态、完整输出的摘要。有效输入按原文下标和输入摘要组合排重。

## 解释边界

[core8.mjs](core8.mjs)沿用 [portable.mjs](../hia_arm64_portable/portable.mjs) 在 00beba8 的语法读取、块与类型检查、解释循环。原入口只导出两项 v9 工具，故在本目录保留独立的 v8 适配，未改变旧入口。增加布尔常量、字节写、区间复制与填充、区间内移动及异或等操作。只接受三缓冲区签名，由预检调用方绑定固定源码。输入与输出分别至多 2 MiB，工作区至多 4096 字节。每次调用上限为 300 万步，664 与 671 单次上限为 4000 万步。步数按每次进入基本块和每条操作各一计，区间操作一次计一步，不能用于比较吞吐量。

此子集只适合固定测试。尚需用官方 VM 和两个架构的原生数据回读取得独立执行证据。
