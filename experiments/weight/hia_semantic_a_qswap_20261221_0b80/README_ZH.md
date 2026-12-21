# Hepta 语义 A：原生 HIA 终点 Q 置换资格

日期：2026-12-21。

**原生实现等价验证通过；模型采用仍被独立 law 的负收益阻止。** 本轮真正执行了原生 HIA 门，对全部 177 个固定历史世界、76,984 个状态，核对 461,904 个 Q 字和 76,984 个已冻结 A 动作，全部逐字一致。4,898 处改动只交换原 Q4/Q5，Q0..3 原字保持。没有新父 Actor、DP、拟合或梯度执行。

## 1. 实现了什么

父动作由原合法 mask 的 first-legal argmax 得到。要求六个 Q 有限、Q0 为合法的 signed zero、两提交动作都合法、Q4/Q5 互补，并要求现有解析 bank[7] 概率有限且位于 [0,1]。

父选提交时，其最大分数严格大于零，且严格高于所有合法的 Q0..3；互补的另一个终点分数严格小于零。因此当 bank7 的多数标签与父标签相反时，仅交换原 Q4/Q5 就把唯一最大值移动到 A 的目标标签。最大分数、继续/停止规则和其余 Q 字不变。父不提交或标签已经相同时，不改变任何 Q 字。全部终点都是 signed zero 时，先出现的合法 Q0 阻止父提交。

程序用普通 hepta.hia.program.v9 的整数、位和借用缓冲算子实现，未使用浮点乘加或 Python 回调。负零只在比较中与正零相等，输出保留原位模式。p=-0 仍满足原概率域并选择标签 4。它是**条件语义程序补丁**，不声称是原 4,324 个静态权重的编辑。

源码及详细证明随包保留。原数学独审已发布于 hepta-private-ci commit fcfd1cc52e9846bf068a4a0627ecb6e83c40423d 的 research/wsp_endpoint_rewire_independent_review_20261221_0b80_hia。

## 2. 数据没有重新生成

输入从已封存的新 LP 原生资格包恢复。该包 SHA256 为 366d8b657021059e7665458247d3d463bd26dd5718b010e789bb8ed6f81ea0e7。只取既有 X85、父 Q6 和 mask，不执行原 LP 或父 Actor。

每个世界恢复的父 first-legal 动作都必须匹配原 E6 actions 的 SHA；完整 X85 必须匹配原逻辑字节哈希；bank7 每个字还须与本轮 semantic177 保存的 BANK7.f64le 逐字相等。最终 gold 动作直接取已运行且已冻结的 A_submit_label_ACTIONS.u8。预期 Q 仅根据该 gold 是否改变终点标签，复制或交换原 Q 字；原生输入不包含 gold 动作。

semantic177 新输出包 SHA256 为 ef25ab18eb10c1551889dae2d9e8597b98f210532a23a5147326a8cc13572930。其 RESULT 为 29,282 字节、SHA256 462d6c7662d2fa134baca767bb4c6042dbd075b7d5b5eb506b205a7d01cf7d00，完整绑定并随包保存。

## 3. v1 失败保留，v2 没有放宽守卫

第一次 v1 协议 SHA256 为 7188f99ce16b98eecb095e7579edd2c07841f9b4351b37026843fc40c825f008。准备脚本选择 GCC-14 链接驱动，链接引入 CRT 弱导入。原来的“只允许 abort”检查在加载前拒绝。v1 有一次 assembly/compile，**native load=0、native calls=0**，不是通过资格。

随后新建 v2 独立 claim，选择原封存资格使用的直接链接器 /usr/bin/x86_64-linux-gnu-ld.bfd。其文件仍完全相同：1,861,256 字节、SHA256 d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b。HIA 源码、52 个编译器文件和所有 wire/gold 数据均不变；导入、ABI、entry-count 守卫均未放宽。v1 原协议、失败 RESULT 和所有构建输出保留。

v2 冻结协议 143,005 字节，SHA256 ff2dfb309a62c98a748c2340a3f42e4227c50ca1e81bfb790d0d25c25dbcfbaa。v2 单次运行通过后没有重跑。

## 4. 实际资格结果

| 检查 | 结果 |
| --- | --- |
| 完整历史世界 / 状态 | 177 / 76,984 |
| 六 Q 字比较 | 461,904，逐字一致 |
| 保存的实际 A 动作比较 | 76,984，逐字一致 |
| 精确 Q4/Q5 交换 | 4,898 |
| 原生调用 | 203：26 个合成 + 177 个实际世界 |
| 有效边界用例 / 拒绝用例 | 9 / 17 |
| 只读输入映射 | 203 |
| 映射创建 / 关闭 | 406 / 406 |
| 整块输入、完整 canary、全 fenv | 全部保持 |
| 编译器进入次数 | assembly 1、verify 3、emit 2、compile 1 |
| 新 Actor / DP / Python 候选调用 | 0 / 0 / 0 |

边界覆盖 p=.5、p=-0、signed-zero Q、非提交平局、仅 STOP/两提交合法的 mask、NaN/Inf、非法概率、非互补终点、错误父动作、非法 header/count/extent。所有输入行完整预检之后才写输出；包括“第一行有效、最后一行 NaN”的拒绝用例，整个输出保持初始字节，没有部分提交。

v2 RESULT 为 304,485 字节、SHA256 47520b7aacd3d44ce4e558641c4fd9ed0ca420a449b40eae0c51439fc4d2da30。ELF 为 30,120 字节、SHA256 33f2aca6eaa40c31781fe0f63755f545a474288f50abda30ee2469feba49536b。机器码独立检查确认仅导出 hia_endpoint_label_qswap_v1、未解析导入只有 abort，未发现浮点算术或 MXCSR 指令。HIA 程序浮点算子数为 0。

## 5. 独立保存字节审计和成本

独立审计没有再编译或调用 native。它检查 681 个输入 pin、823 个保存输出文件共 2,422,774 字节，重新解码所有保存 native 页面，核对 header、全部 Q 字、动作、交换位、输入和 canary。审计通过，CPU 为 0.335354258 秒。

v2 本体 owner CPU 为 1.378668168 秒，链接子进程 CPU 为 0.103144000 秒，wall 为 1.492880062 秒，峰值 RSS 为 34028 KiB。v1 失败成本也保留：owner CPU 0.679575290 秒、子进程 0.177261000 秒、wall 0.892291548 秒。准备阶段的数据恢复、参考 argmax 哈希复原和归档成本与 native 执行分开记录。没有匹配的 Python 速度基准，不声称加速倍数。

## 6. 科学质量决定不随原生资格改变

原 semantic177 A 相对 E6 的结果如下，直接来自绑定的原 RESULT，未重算：

| law | 负根 | 正根 | 负状态 |
| --- | --- | --- | --- |
| independent | 4 | 26 | 660 |
| learned | 0 | 30 | 0 |

因此 A 不能获得统一双 law 采用。当前原生通过仅证明实现等价，不提供 fresh 泛化、生产 NDU、真实二元风险或交易收益保证。每次调用的额外程序成本尚未绑定生产 pricing/owner/generation，不能把实现成功当作已定价接纳。

这是 research ABI 资格；没有部署生产 MCP，没有改 Pocket4 训练模型或订单，没有编辑原 checkpoint 参数。后续验收必须分别检查原生实现、schema/generation/parent 身份、两 law 科学质量和费用授权，并在拒绝时恢复隔离工件。
