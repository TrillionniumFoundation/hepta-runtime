# R12 公开补充材料：结构合同、文献、成本与固定14臂图

本目录只汇集已经完成并保存的报告、只读审阅、原统计数据与原图。此次交付没有新的模型/读出前向、训练、求解、任务评分或绘图，没有修改 R12 正文及原科学结果。文件字节与原 Library 身份见 [LIBRARY_REFS.json](LIBRARY_REFS.json)。

## 内容与范围

- **Operator Invariants**：将原 HCSN 动态程序中的边界凸组合、显式输运非负余量、FIFO/reset/escape 质量账及特征域写成理想实数合同。附独立静态审阅；不是完整 F64 机器证明，也不将物理有效性等同于分类收益。
- **Literature Refresh**：原作者来源的补充核验，使用已纠正标题的 Library v1；作者结果、预印本状态与本轮实际复现边界分别表述。
- **Scientific Event Ledger**：公共 JSON 与说明。有限 CPU 合计只覆盖指定不重叠事件，未知成本仍未知；保留失败、嵌套计时范围和历史截止点，不当作整个任务总算力或持续时长完成声明。
- **Fixed14 图和输入表**：完整14臂 DEV/TEST 汇总、原 SVG 与原绘图脚本。teacher 历史训练、闭式拟合与梯度对照成本不同；固定官方测试已经曝光，不能继续称为后续未见测试。

![固定14臂实际结果](Hepta_HCSN_Fixed14_Test_20261221.svg)

原 fixed14 完整公开结果位于 [固定提交 6b1b53aa](https://github.com/TrillionniumFoundation/hepta-runtime/tree/6b1b53aa45ec3bcc7827a2a0ca056b55845c07ad/experiments/weight/hcsn_fixed14_dev_then_test_20261221_4e1f_r3/completed)。这里的图没有重新计算模型成绩。

## 图形重建入口

`plot_fixed14.py` 原本已使用相对路径，因此保留逐字原件，无需机械修改。它从自身所在目录读取 `FIXED14_ROOT_REPORT_DATA.json`，将 PNG/SVG 写到上一级的 `library_uploads` 文件夹。已安装 Matplotlib 的环境可运行：

```sh
python plot_fixed14.py
```

原保存 SVG 的 creator 为 Matplotlib 3.10.8。本次只做代码静读、AST 解析与字节核验，**没有运行该命令**。重新渲染可能改变 SVG 时间戳、标识符或字体呈现；原 SVG 的 SHA 是保存证据，不承诺任意环境逐字重建。独立审阅 JSON 中的历史本地路径是原审阅定位信息，不是读者的运行依赖。

## 保全原则

仅这份公开白名单进入本目录；不包含私有模型、逐行标签、激活数组、私有服务回执或详细私有成本账本。Library 引用保留精确 ID 和版本；公共材料中的历史结论及统计截止点未被此次发布刷新。128 格后续分析仍是另一个独立事件，不能把本目录当作它已经完成的证据。
