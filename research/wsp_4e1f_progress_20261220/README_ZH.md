# WSP 当前研究入口：2026-12-20

本索引汇总4e1f本轮实际执行。完整主报告在Library第9版；解析Hepta Neuron、Pocket4 Laya与公开Qwen分别记账。

**已取得旧设计集合上的定向根收益修复，但固定939b在新增128个模拟世界上出现退化，尚未获得稳定的新任务能力提升。** IID两套law均为18改善、7下降、39持平；OOD为4改善、3下降、57持平。四项预定符号检验经Holm校正均未显著。旧49世界全部端点值保护及同一共享θ的连续保护保持成立，适用范围是原已暴露有限设计。

进一步对576→939b保存分数的整个步长区间作精确根值扫描：保证256个新世界/law根值都不下降的区间为[0,0.006343824673227086]，该区间全部根增益为零。刚越过右端点，IID世界52在两条law下都损失约0.09。这排除了仅缩小当前分数方向就取得严格受保护收益的方案；下一Q147方向转为排除坏优势动作，并保护通向正优势目标的可达前缀。[完整结果](https://github.com/TrillionniumFoundation/hepta-runtime/commit/8cdad6673fa90450f4d1a3dcd6386157a91ca5d6)。

实际Pocket4仍是Laya/mmBERT计算图，不能把研究模型的机制名直接当成它的张量名。ACT30臂与PRICE24臂没有任务准确率/决策收益改善；保存表示分解定位出强option固定项与近一维主导交互。新增480条真实完整推理已完成，480次started/returned一致、9头字节不变；完整原件已收回并Library保存，旧固定校准器的480条保存概率评分已冻结并获准单次执行，结果待收集。它们是历史数据，真实未来成熟观测仍为0，原报价/执行依赖仍未恢复。

公开Qwen已完成两张BF16张量的作者字节复现、实际HIA两张量448次scatter/undo、FP32/T4完整模型15次forward与全模型字节恢复。它们分别证明编辑互通和功能执行，没有证明作者准确率或GPT自主寻找方向已被复现。作者实际报告使用think35、32768 token及presence penalty 1.5；八题四组消融正在按该采样设置准备，仍与作者BF16/vLLM及每题2样本存在明确差异。独立原作者CPU评分器已安装，24/24原预期样例通过并完整保存；没有实际模型答案评分。

工程上，原gzip/F64 MCP已有实际stdio资格；Joint196 Rust规划与精确线性检查11项测试通过；新的4个受限MCP规划路由及10项新测试源码已发布，21项定向资格已启动、终态待收集。完整规划求解、模型前向与价值检验仍没有全部HIA原生化。

本轮继续推进实际480条评价、新方向所需H49与目标路径兼容性、公开模型四组生成与评分、MCP新接口实际资格及全成本对照。计算时长、局部损失、文件保存和软件测试均不代替任务质量闭合。


## 既定方向的全区间结果

![精确根值全区间](../../experiments/weight/fresh6_root_value_path_20261220_4e1f/root_value_path.svg)

| 目标 | 已获得证据 | 下一项尚缺 |
| --- | --- | --- |
| Pocket4实际状态区分改善 | ACT30臂、PRICE24臂及条件可达上界；480真实推理完成 | 固定校准480评分、上游表示编辑后的实际质量与未见数据 |
| 新Q147稳定根收益 | 旧49定向收益，128新世界负例，整方向精确排除 | 完整H49、共同安全目标/路径、新候选真实Actor与新验证 |
| GPT自主理解并定位权重 | 作者原差分/公式逐字复现及谱定位 | 独立搜索轨迹、同信息预算定位和搜索成本比较 |
| 公开WSP任务质量 | Qwen完整功能执行、原作者评分器准备/资格事件 | 四组真实生成、严格评分；car完整依赖与三组实际rollout |
| HIA原生闭环 | ACT/F64/B49/BF16真实编辑、拒绝和恢复；原MCPstdio | 新规划MCP实际资格、原生求解与更完整模型/价值执行 |
| 真实未来交易验证 | 512标签契约及152原报价核对 | 原报价依赖恢复后的新成熟观测；当前仍0 |

这些缺口继续按各自真实输入与单次事件推进，不通过改写失败、重新命名旧数据或延长空计算来声称闭合。

## 当前执行与固定来源

新21项MCP定向资格已按固定726源、两核/8GiB/原测试预算启动，真实终态待收集。八题Qwen四组草案的4h时限与当前Colab≤600s合同不兼容，尚未计划或分配；Kaggle三个现有候选的只读评估均返回HTTP_ERROR/ready=false；这一结果不能单独判定凭据无效。正在核现有桌面GPU及环境，不改原采样长度或运行限制。输出将按现有32MiB文件上限分卷。

- [旧49共享连续θ](https://github.com/TrillionniumFoundation/hepta-runtime/commit/b32cae8bbcac4040ea87e69a7fd1d9ea328c78ba)
- [Fresh6 128世界五组](https://github.com/TrillionniumFoundation/hepta-runtime/commit/d50177994d679be37a2945f25e573c993038140b)
- [精确根值归因](https://github.com/TrillionniumFoundation/hepta-runtime/commit/d7748a3c2cd3e2fba879e6f716d3db77050fac15)
- [实际PRICE表示分解](https://github.com/TrillionniumFoundation/hepta-runtime/commit/301f16bddc06aac25f01f36ff3978d425682d8c6)
- [HIA BF16实际Qwen两张量](https://github.com/TrillionniumFoundation/hepta-runtime/commit/324118316a916c6aee0b4a7d707b68670748385f)
- [原Joint196 Rust 11测试](https://github.com/TrillionniumFoundation/hepta-runtime/commit/03fd0204c849edace97202d78131423e14a1a6eb)
- [新方向理论与受限MCP准备](https://github.com/TrillionniumFoundation/hepta-runtime/commit/88607a99892d388b9b492af83a96e97d607503f9)
- [原作者评分器24样例实际完成](https://github.com/TrillionniumFoundation/hepta-runtime/commit/3a0d262c052797e3e1be444f31372609cc43a628)
