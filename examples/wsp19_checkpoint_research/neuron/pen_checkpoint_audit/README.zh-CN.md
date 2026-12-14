# PEN 小型真实导出的身份与数值审计：恢复版

**当前 10,664 字节导出是 64 步 Adam 后的 phase 模型。原报告的 2956/3498 属于更早的 ridge 阶段；当前导出的原报告分数是 2879/3498。** 本次恢复重新取得固定 Git 对象，核对了全部610个可训练 FP32 参数与保存的最终 state 逐字节一致，不能把较高的早期分数标到当前模型上。

共享工作区重置导致先前尚未推送的审计包丢失。本目录是独立恢复版，保留旧文件哈希和先前观察，但不声称重现旧交付文件的精确 bytes。恢复运行只分析原模型、fixture 和现成输出归档：**0 新模型 forward、0 训练、0 GPU 调用、0 新数据选择**。原两次8行 C scalar replay 的运行记录已在先前工具输出中观察到，但其可执行文件、源码及原始输出 bytes 未能从重置后的工作区恢复；本包对它们只保留明确标识的历史观察。

## 1. 本次真正重新核验了什么

从 `TrillionniumFoundation/hepta-private-ci` 的固定提交重取24个上游文件，共307,460字节。每个下载实际 bytes 都核对 Git blob SHA1、SHA256 和长度。

| 对象 | 固定身份 |
|---|---|
| 当前源提交 | `b49ecb2b7b88c95a855572b815bc514ac8413ca2` |
| 历史训练/归档提交 | `bba0205d677fb42bbecf570df7d08dc55883b30b` |
| 完整模型 SHA256 | `2efca33c1270f0f38ca8489db93dbc4ca3326111a48700a3014efe792dcc4f74` |
| 8行 fixture SHA256 | `284a5cc89d5de03322252d533c2d444b7a44ebc210d200e7afe23561a3507e10` |
| 历史 gpu_result SHA256 | `f67c781382b84e8aaed0591099fff1be5e93700d2f2e1779ea2ca183c8611392` |
| scalar 解压输出 SHA256 | `cd6ae86eb645f766f369b1eb0ea675a6e3c1f9cf17de91e94b55662ff7096abb` |
| ATen 解压输出 SHA256 | `d3b91e2994cd2f4fa2941bae42fe1998c1c4a3c02497ccdf55f741bf8f9e8d1e` |

完整源身份见 `SOURCE_IDENTITIES.json`；实际恢复代码、冻结分析合同和运行回执均在 allowlist 中。模型、原始输入、完整 logits、提供方账户信息和原始归档均不在公开交付列表中。

## 2. 模型结构与训练归因

导出格式 HCSNPD01，8字节 magic 加2664个 little-endian binary32，共10,664字节；全部值有限。

| 字段 | shape | 数量 | 角色 |
|---|---|---:|---|
| mean / population sd | 各[2] | 4 | 冻结训练集归一化 |
| price table | [1025,2] | 2050 | 固定解析表 |
| embed.weight | [24,2] | 48 | 可训练 |
| embed.bias | [24] | 24 | 可训练 |
| gain | [2,24] | 48 | 可训练 raw gain，forward 经过 softplus |
| head.weight | [10,48] | 480 | 可训练 |
| head.bias | [10] | 10 | 可训练 |

本次重核610个可训练参数全部等于 `gpu_result` 的 phase 最终 state bytes，归一化等于历史导出报告，2050值表的哈希也一致。原脚本先写 ridge readout，然后进行64步 Adam，最后才保存 state；它没有保留可用来逐字节对照的更早 ridge 完整 checkpoint。

输入为八个有序二维0–100整数坐标。24个神经元做嵌入、sigmoid、解析表插值、驱动、解析首次阈值时间与 reset 后余时推进；输出包含衰减 spike count、连续 phase 与 smooth bump。24维时均特征与24维末状态组成48维 readout 输入，最终为10类数字 logits。固定表的两个通道是归一化 equity 与有限项 credit-loss，不是10类标签的类别概率，也不是已经验证的交易 Call/Put 互斥概率。

这是 PEN profile；它没有包含真实 Laya scorer/ACT、fit53、Belief、Continuation Q 或 NDU 策略目标。不能因为存在解析 reset 就把其分类结果解释为生产交易收益或整套 NDU 的修复。

## 3. 原始训练与 test 的契约

原脚本使用官方 PenDigits train7494、test3498，train-only 均值和总体标准差，三个 arm 都用 seed8529。先在完整训练隐藏特征上解 ridge（λ=1，readout乘5），再用 Adam lr0.003、batch192、64步更新全部可训练参数。源设备报告为 Tesla T4、torch2.11.0+cu130，并有算术检查10416。

下面都是重新取得的**原始报告指标**，本次未载入完整标签重算准确率：

| arm | ridge 正确数 | ridge CE | Adam64 正确数 | Adam64 CE |
|---|---:|---:|---:|---:|
| jump | 2534/3498 | 1.0126689672 | 2449/3498 | 0.9966273904 |
| generic | 2948/3498 | 0.6677547693 | 2883/3498 | 0.5689154863 |
| phase | 2956/3498 | 0.6434939504 | 2879/3498 | 0.5937294960 |

三组64步后 CE 都下降而 top1 都下降。这个单 seed、固定预算观察不足以宣称直接编辑普遍优于训练。phase ridge 比 generic 多8个正确，最终却少4个；解析表优势并未在这两个阶段保持同一方向。ridge 是作者写定的闭式程序；这不是 GPT 自主发现电路的复现，也不是从这个已训练最终模型出发修复了它。

源代码核对原 UCI ZIP 摘要 `1e02bea023613c2b11c9492f6f34caf975420455934f3527d270cee9a1f03b64`。此次恢复没有下载该 ZIP，所以该 ZIP 身份属于源码与历史报告声明，不能写成本次实际重新计算。test3498 是此前反复暴露的官方测试集，**不是本轮新增独立未来 holdout**。源码会记录多个阶段的 test 分数，所读代码未把 test 标签用于梯度或自适应早停；这仍不恢复数据的未暴露身份。

## 4. 旧8行 C replay 与当前可复验范围

固定索引为0、1、24、512、1313、1790、2048、3497，包含既知 tie/误差案例。这些是源项目选择的 fixture，不是本轮随机抽样。fixture 中的 class 是旧 scalar 预测，不是 ground-truth，因而不能计算“8行准确率”。

重置前的原审计独立将固定 Rust 操作顺序翻译成 C，使用显式 fmaf、禁止一般表达式自动融合和 fast-math，两次冷进程完成16次预测：80/80 logits 与原 scalar 逐位相等，spike 全相等，356字节输出包两次完全相同；总墙钟约0.3989秒，包含编译。该观察保存在 `ORIGINAL_OBSERVATIONS.json`，原 raw 运行文件已经丢失。本恢复包没有把从源归档读出的参考结果冒充新 C 执行结果，也不提供已丢失 C 源的“同哈希重建”。

本次实际重新核验的是：当前500字节 fixture 的每个43字节输出记录，与完整 scalar 归档对应索引逐字节一致。它建立 fixture 的身份与历史输出来源，**不是重新执行 forward**。

## 5. 两份完整归档的数值稳定性

此次实际读取两份3498行归档，共6996条记录、69960个 logits；检查 packet 格式、类别=本行 first-index argmax、class digest、总 spike 和原输出 SHA。

| 指标 | scalar | ATen |
|---|---:|---:|
| 唯一 top1 行 | 3496 | 3498 |
| exact top tie 行 | 2：1313、2506 | 0 |
| 最小 top1 margin | 0 | 1/2048 |
| median margin | 2.3018798828125 | 2.3021240234375 |
| 严格 margin>2ε 覆盖 | 3491/3498 | 3491/3498 |

逐行 ε=max类别绝对 logit 差。ε 中位数0.0029296875、均值0.0028827857、最大0.009765625；1120行至少有一项超过0.003，34980项坐标比较中1217项超过该阈值。两份归档仅1313行 argmax 不同，spike count 所有行相同。1313的 scalar top1 margin 为0，ATen为1/2048，ε=1/256，不能给出稳定证书。2506虽 scalar 有 tie，两端 argmax 仍相同。

证书使用 `Fraction` 精确表示读出的 binary32 值，没有比较容差。若某向量第一名与第二名的差 m>2ε，而另一个向量每坐标差≤ε，则每个竞争项的差最多损失2ε，仍严格为正，故唯一 argmax 一致。各方向覆盖99.7998856489%；两个方向同时覆盖3490行、任意方向覆盖3492行，0错误证书。m=2ε 的1326行按严格条件正确排除。未获证书不等于预测一定改变。

这个 ε 是两份已存在输出的**观察差**，不是所有设备、所有输入上的 backend 误差定理。原 scalar CPU gate 因最大 logit 差超0.003且1行 argmax 不同而为 **false**，恢复后保持 false。原报告的 scalar2880/3498 与 ATen2879/3498 仍是源报告，未在本次恢复中重新用标签计算。原 CUDA 仅保留前25行完整 trace，不能把这里的3498行 scalar/ATen比较写成全量 CUDA 对照。

当前 readout 权重和 bias 的 L2 分别约34899.80和41481.23，巨大项相消会使近 tie 对算术次序敏感；这里只是结构与数值上的合理解释，没有隔离消融证明误差全部来自最后一层。

## 6. 恢复成本、保留边界与交付

本次恢复代码冻结后只执行一次，墙钟4.07291秒、CPU4.05546秒；重新核验24源对象，来源字节未变。0模型 forward、0训练、0 GPU。计算成本不能与源 T4 训练时间组成硬件公平性能对比。

只发布 `SHAREABLE_FILES.json` 列出的文件及该 allowlist 自身；不要递归复制 private 目录。`MANIFEST.json` 给出当前恢复版的实际哈希，`ORIGINAL_OBSERVATIONS.json` 给出旧文件观察哈希和恢复缺口；二者不能互相替代。

## 一手来源

- [当前 Rust forward](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/b49ecb2b7b88c95a855572b815bc514ac8413ca2/codex-rs/hepta-neuron/src/hcsn_pen_phase.rs)
- [当前 fixture 说明](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/b49ecb2b7b88c95a855572b815bc514ac8413ca2/codex-rs/hepta-neuron/fixtures/hcsn-pen-phase-v1.md)
- [历史训练程序](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/bba0205d677fb42bbecf570df7d08dc55883b30b/qualification/hcsn_boundary_telemetry_20261201/gpu_pen/experiment.py)
- [历史训练结果](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/bba0205d677fb42bbecf570df7d08dc55883b30b/qualification/hcsn_boundary_telemetry_20261201/gpu_pen/gpu_result.json)
- [原导出与全量比较合同](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/bba0205d677fb42bbecf570df7d08dc55883b30b/qualification/hcsn_boundary_telemetry_20261201/pen_phase_reader/qualify.py)
- [历史 scalar replay 报告](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/bba0205d677fb42bbecf570df7d08dc55883b30b/qualification/hcsn_boundary_telemetry_20261201/pen_phase_reader/gpu_rust_replay.json)
