# HCSN 原训练、输入编码与官方测试边界：只读来源核验

## 已闭合的来源

本次未重训、未运行模型或测试评估，也未解析官方测试标签。当前主干 `dd25ea192c1be82044066706d38d894f74865ee6` 的 HCSN fixture README 经提交历史追溯到集成提交 `affef734b2d0dff55b3081ffa9f992d43de6926c`。该提交明确从 `c3a090dc05ece8a6c821cd9fc39fd489ec33d38b` 移入有界数学实现与冻结数值测试，没有移入完整研究工作流。原始研究在后者的 `research/hcsn_continuous_boundary/`。

原始 `export_trained.py` 的 Git blob 为 `c8fc02ab0e08c70390f5ec3c217155fa84cc4709`，实际 5695 字节、SHA256 `f231fba9c8280ca4c9b47d17922d5faaabfb85395d5bd92039ce032765eced25`。它位于 `audit/native_continuation/hcsn_qvi_native/`。同目录 `SOURCE_IDENTITY.json` 明确绑定该哈希；并非由本轮重建的近似实现。

原始 `experiments/primary_training/archives/training_seed271_initial.tar.gz` 为 287343 字节、SHA256 `1ab993099dd0be33c78316837a4edd29f5377957fa7f7ae4f188a9eae40f4fd6`。本轮核对归档 42 个普通成员的全部 SHA256，只提取 9 个源代码与协议文件；数据、拆分、模型、预测数组仅作字节哈希校验，未用 NumPy/PyTorch 加载。原包保留了当时部分失败状态，本轮没有将其改成成功。

## 数据身份与实际拆分

两项身份与当前 TRAINED_EXPORT 完全相同：

| 项目 | 字节数 | SHA256 |
|---|---:|---|
| `training/data/pendigits_train_only.npz` | 98647 | `f2fa113df27bcb7b79f8131e0477b7560b5d44c6788aeccd9bbe92bcb9e47160` |
| `training/results/split.npz` | 11905 | `ebfc06efe1a440a93699e851fe9a31801e87290337905a02ad7781ef06732e20` |

原 `train_validation.py` 为 13474 字节、SHA256 `69641247c449e522f3957e95eebf031d7283a426a234ecf15eedbc48cf7b3aaa`。它仅接受 NPZ 成员名列表等于 `['train']`，载入 7494 条官方训练侧数据。拆分代码使用 `np.random.default_rng(20261208851)`；对标签 0–9 逐类打乱索引，前 `len(indices)//5` 条入开发集，其余入拟合集，最后分别排序索引并封存。实际协议记录 5999 拟合、1495 开发。三个训练种子 271、577、911 共用此拆分，训练随机种子不重新划分数据。

因此 1495 条是用于模型选择的开发集。它不是官方测试集，也不是按书写者隔离的新测试集。当前本轮对此开发集的任何 head 修复与特征对齐，均不能同时充当未见数据评价。

## 训练和模型选择边界

原训练为 20 轮、batch 256、Adam 学习率 0.02、全局梯度范数裁剪 5。只在轮次 0、5、10、15、20 评价开发集，按开发交叉熵严格下降才替换所选检查点，故平局保留最早轮次。原始模型、锚定模型及机制对照均是自动微分/BP 训练结果；原锚定训练的准确率改善不能归到本轮免梯度编辑。

锚定模型初始化时使用拟合集隐特征的总体标准差，最小值夹到 1e-4。参考输入的前四维全零、第五维保留位置；训练时随 core 参数重新前向，参考特征梯度保留。初始 readout/offset 同步重参数化以保持初始函数。原 exporter 将所选锚定 core 转为 F64，重新计算固定 oracle 的参考特征，执行
`W_eff = W_prime / scale[:, None]`，
`offset_eff = offset_prime - phi_core(anchor) @ W_eff`。
这保留同一 F64 core 下的锚定表达式；原 Torch F32 与 native F64 的数值差另行测量，不能称不同执行精度逐字相同。

## 可直接复用的输入编码

`train_validation.convert` 与 `export_trained.py` 的归一化表达式一致：

1. 原每行前 16 个整数坐标转 F32，按顺序 reshape 为 8×2，再执行除以 50、减 1。
2. 每点加入二维坐标增量；第一个点增量为 0，其余为相邻点差。
3. 另加 F32 `linspace(-1,1,8)` 的位置特征。每个原始点形成五维向量。
4. 原训练每个五维向量连续重复 10 次，形成 80×5 输入。exporter 保存 8×5 unique 值及 repeat=10，重放时重复并提升 F64。

`development_inputs.bin` 格式是 8 字节 magic `HCSNI01\\0`、大端三个 u32（N=1495、unique_steps=8、repeat=10）、按 C 顺序的 F32LE unique 数组、N 个 uint8 标签。这里 F32 归一化后再提升 F64 的顺序属于合同，不应改成直接 F64 归一化。

模型格式 `HCSNQ001` 是 198 字节头加 166 个 F64LE 参数，总 1526 字节。七组依次为 input(4,5)、bias(8)、raw_gains(8,2)、links(24)、initial_boundary(8)、readout(8,10)、offset(10)。这与 PEN/r19 或其它 HCSN fixture 不是同一族，不能借其数据集替代。

## 官方测试的真实来源与仍未闭合部分

UCI 官方数据页明确：44 位书写者中，30 位用于训练、交叉验证与书写者相关测试，另 14 位用于书写者独立测试；原输入的 8 点是经平移/尺度归一化后的弧长等距线性重采样，不是 8 个原始物理时间采样。原 Hepta 训练协议也明确 10 个内部重复步不是传感器时钟。

官方页面列出的独立测试文件名为 `pendigits.tes`；原研究 README 记录 3498 条测试记录未在训练、模型选择和该汇总中读取。当前来源核验没有下载、解码该文件，没有访问它的标签或模型预测。已读取归档内 DATA_PROVENANCE 的 `source_sha256=1991bb477163e1a68b3ac97ae905809751f256403e399661de077d186668ce05`，但仅凭这份 239 字节记录无法确定该 SHA 所指原始容器的精确 URL/文件名；不把它冒充已经绑定的官方测试文件哈希。

未来正式测试仍需独立预先冻结：最终全部候选与单次评价规则；官方测试文件的确切版本、字节数与 SHA；原文件顺序；上述完全相同的 F32 编码和 10 次重复；真实 native/F32 数值口径及资源预算。不得用官方测试调 head/阈值、挑候选或选择超参，也不能把此处的元数据阅读当作完成测试评价。

## 本轮保留的访问与恢复限制

GitHub 普通 fetch/fetch_blob 不支持该二进制归档，返回 UTF-8 限制；之后使用同一固定路径/提交的 `fetch_file(encoding='base64')` 合法取得原字节。一次本地内联大参数命令在进程创建前被 `Argument list too long` 拒绝，未执行；改为先落纯数据再由短脚本校验。UCI 旧 `pendigits.names` URL 的网页工具打开失败，未用该失败补造内容。上述均不涉及科学重跑。

## 原始来源

- 固定 exporter：[GitHub](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/c3a090dc05ece8a6c821cd9fc39fd489ec33d38b/research/hcsn_continuous_boundary/audit/native_continuation/hcsn_qvi_native/export_trained.py)
- 原训练说明：[GitHub](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/c3a090dc05ece8a6c821cd9fc39fd489ec33d38b/research/hcsn_continuous_boundary/experiments/primary_training/README.zh-CN.md)
- 原归档及成员清单：[GitHub](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/c3a090dc05ece8a6c821cd9fc39fd489ec33d38b/research/hcsn_continuous_boundary/experiments/primary_training/ARCHIVE_MANIFEST.json)
- UCI 数据元信息：[官方数据页](https://archive.ics.uci.edu/dataset/81/pen+based+recognition+of+handwritten+digits)，DOI 10.24432/C5MG6K。
