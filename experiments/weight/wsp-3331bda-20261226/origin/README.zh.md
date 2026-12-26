# BF16 位置表修复与真实事务

本次把 Looped WSP 作者发布的 30×30 网络位置表打包成一个形状为 [2,128,35] 的真实 BF16 张量。两张表分别对应行列。先将原权重舍入为 BF16。修复仅访问前 30 项的线性坐标与平方通道。其余行保留供审计，修复版**只能用于固定 30×30 域**。不能将 30 以外的表项与平移后的坐标混用。

[来源与复现协议](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/e9a2e700306ee1f3c6ed58cb7cc9b8c86746de0a/research/wsp-3331bda-20261226/looped)固定了 [Looped WSP 代码和权重](https://github.com/mbzuai-oryx/LoopedWSP/tree/faa5fa4f7fc5c0d82a7a47895ad7521d9cbc40dd/weights)。平移编辑和 HIA 事务是追加实验。作者原始文件不在本目录中复制。

## 实际执行

1. [导出](export.py)两张原表，先将所有参数舍入至 BF16。在隔离 Linux 进程内启动固定 Runtime，按目录和文件摘要开启 REA 快照。分块读取，检查所有 17,920 个载荷字节。
2. [HIA 内核](position.hia)验证索引、尺寸、原字、表号、坐标范围和目标列。它把 r 换为 r−14，将 r² 换为 (r−14)²。通过整数移位、保留位和偶数舍入构造 BF16。每列第 7 行的平方保持 49，所以 120 个在域位置共需 118 处修改。其他位置未被编辑。
3. [原生执行器](apply.py)将 118 个原字和新字作为同一个工件请求提交。逐字节核对整个候选、原件和恢复副本。独立进程重启后再次恢复。共 28,567 个 ABI 和边界对照通过。[收据](receipt.json)记录了程序、编译产物、全部 118 个索引和新字以及三个原件摘要。该工件仅用于验证，不激活。
4. [真实重载](replay.py)把运行器实际返回的修改重新应用于同一受损输入，核对结果摘要，再装入完整的 19,936 参数网络。独立计算的平移权重与重载后所有浮点数组逐字节相同。用作者网格引擎对训练集前 8 题重跑，[8 题均命中标准答案](verified.json)。此处与 1,000 题量化试验通过完整权重摘要关联，未新增独立测试集。

两张表的数值恰好满足原来的已知解析几何。编辑在没有训练标签时可从给定结构推导。实验没有表明任意模型的位置编码也允许这样修改。复核中 BF16 用于权重存储，执行仍为 FP64。

## 复核

按相邻 [bridge](../bridge/README.zh.md) 设置 Linux HIA 编译器和 Runtime。STUDY 为研究仓库中包含 looped 目录的路径，UPSTREAM 是上述 LoopedWSP 快照根目录，DATA 含原始 train.csv。最后一项默认使用已有收据。

```sh
python3 -B export.py "$STUDY" "$UPSTREAM" /tmp/origin.z
python3 -B apply.py /tmp/origin.z > /tmp/origin-result.json
python3 -B replay.py "$STUDY" "$UPSTREAM" "$DATA"
```

## 低精度执行的适用范围

[后续真实 PyTorch CPU 测试](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/e9a2e700306ee1f3c6ed58cb7cc9b8c86746de0a/research/wsp-3331bda-20261226/loop_native_precision)检查了两种分数缩放。只移动存储表时，BF16 两种路径在训练前三题全部失败。FP16 先存点积时失效，使用 addmm 缩放时通过。把原点、常数和投影系数一起改成共享比例 36 的结构后，两种格式与两种缩放顺序都通过全部查询和三道题的逐轮核对。本目录原生程序只执行 118 个存储字的原点平移，未包含新的投影系数。选择它之前必须确认后续计算精度。
