# WSP23 完整 QVI 参数运输与 ever-hit 语义：独立审阅恢复版

本文件从共享 scratch 重置前保留的只读审阅笔记恢复。它不是旧文件的逐字节恢复，也不是一次新的运行或重新读取原始模型的资格检查。下述哈希和数值均明确属于先前观察。原 READ_ONLY_CHECK.json 的记录 SHA256 为 `156f6e2a8b5fbdf7fa6a0fb7a90ba4ec673facae941195e38281d55c68ea0b4f`。

## 1. 完整 artifact 运输的成立范围

先前读取 raw、anchored 两个1526字节真实 QVI 导出及已完成 native apply/inverse 的结果，逐字节核对 candidate=target、restored=parent。未调用 patch 内核或模型，不产生新实验。

| 对象 | 先前观察 SHA256 |
|---|---|
| raw 完整 artifact | 143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299 |
| anchored 完整 artifact | 0ceae27ca0dab28d059612fc88d395475e543f349c71c4122eafb3f1204e3f26 |
| 共同198字节头 | b0dfebca6ea40d6546f800d9fcb30bce9cd37936153efb952683b8201c5a8810 |
| native image | a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225 |
| WSP23 protocol | 72bb3ecdca3cbe59fa3dd7b933fad3d24100f7e44e7f31b36ab763718ca7412d |
| run_transport.py | 481171648e0eae7c0b1a30aa91ab5e832cd491e8a6dd13000de914757be60b12 |

头部包含 HCSNQ001、big-endian >5I6H 维度、little-endian 11d 常数及七个 >3HI shape descriptor。166个 little-endian binary64 参数全部有限且全部不同：input20、bias8、raw_gains16、links24、initial_boundary8、readout80、offset10。payload 从198字节处开始，host 先提取独立对齐 buffer 再交 native，并保留头部重新组装。

先前独立重建有序166项(i,old,new)及 inverse(i,new,old)，核对实际字节、完整1526字节候选和回滚、image/build/qualification/source身份一致。因此所观察到的是完整导出参数运输和字节恢复；不等于 native 模型 forward、生产部署、持久事务或进程崩溃恢复。

raw 与 anchored 来自不同训练 checkpoint，上游76参数也变化。anchored 自身 head 的折叠 W_eff=W'/scale、b_eff=b'−phi_anchor W_eff 有代数意义，但 raw→anchored 的质量差不是只改变折叠步骤的因果消融，更不能归因于参数运输内核。

## 2. Ever-hit 与双通道

设 L/U 分别为同一时限内曾触及下/上边界。概率恒等式为：

`P(L)+P(U)=1−P(neither)+P(both)`。

允许 reset 后继续演化时，P(both) 可以非零，因此两边的 ever-hit 边际一般不互补。四个联合事件 none/lower-only/upper-only/both 是一种完整表征，不证明网络必须恰好使用四个输出 logits。两个独立 sigmoid 可表达边际，但不表达 overlap、首次次序或次数。四类联合事件本身也丢失首次顺序和 hit 次数。

先前只读既有15-case结果，核对 horizon=1.5 的三组立即 reset 诊断满足非负联合质量、包含排除恒等式与 Fréchet 界。驱动−1/0/+1的边际和约1.1869880232/1.1925340080/1.1851539317。驱动0的已观察数值：lower=.5864117154746943，upper=.6061222924858765，both=.32577120402297144，neither=.13323719606238532。没有重跑 ODE。

这属于“从实际生成器构造、明确额外加入立即 reset 的诊断 law”，不能说已经证明生产 reset 实现如此。原 fit53 的二分类 deadline 事件也不是这个联合 ever-hit 事件；上述例子不直接证明原任务标签或部署有错。

状态混叠的不可恢复论证以表示实际丢失必要历史为条件；已知初始状态、时长和生成器可以再算无条件 hit 概率，却不能恢复已丢失的条件 episode 历史。

## 3. 结论边界

原运输记录在其单一完整 artifact 格式、编译 image 与既有输出身份条件下成立。ever-hit 恒等式及 reset 反例成立，但不能跨事件定义、跨模型 profile 外推成生产收益结论。此恢复文件只保留既有审阅，当前没有原始私有参数或新 forward。
