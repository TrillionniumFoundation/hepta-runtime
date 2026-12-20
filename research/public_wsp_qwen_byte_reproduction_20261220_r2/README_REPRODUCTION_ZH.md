# Qwen Weight-Space Programming：两张量字节复现

## 实际结果

2026-12-20 在 Colab CPU 上完成固定 p50c 编辑的两张量重建。每个张量调用一次作者原始 `apply_edit.rebuild`，另以 `struct.pack_into` 作独立 uint16 散射；二者与发布 checkpoint 对应张量的完整 BF16 字节全部相同。收回全部原始产物后，根代理再次核验两个 ZIP 的44个成员、原清单37个文件、冻结源与协议，以及完整张量字节。

模型加载、前向、生成、梯度和优化器更新均为0。准确率评测、完整GPT编辑搜索及完整checkpoint其他张量仍未独立复现。

| 固定来源 | 版本 |
|---|---|
| 作者代码 | RikiyaT/lm_understand-logs@4d09ba6d6a7e891dd8063974dfe81b3d78e3494f |
| 基础模型 | Qwen/Qwen3.5-0.8B@2fc06364715b967f1860aea9cf38778875588b17 |
| 编辑模型 | RikiyaT/Qwen3.5-0.8B-weight-space-programming@d1671a178705bcab7644806d23c535517f35723b |
| 稀疏差分 Git blob | f79a64f0be403a092a949f08e2a1c850e995e0e8，387,619 B |

两个张量均为 [1024,3584] BF16，每个7,340,032 B，名称前缀为 `model.language_model`。

| 后缀 | 改变词数 | 涉及行 | 涉及列 |
|---|---:|---:|---:|
| layers.15.mlp.down_proj.weight | 65,260 | 1,024 | 64 |
| layers.19.mlp.down_proj.weight | 64,928 | 1,023 | 64 |
| 合计 | **130,188** | — | — |

编辑后完整SHA256分别为 `82e2d733ea64feaeb4af93a1e065641d3df98b494a8b7576ef2f52e90fe2ee53` 和 `8ef3c61bc36af113ad58e89dbb0a4a14dcba5a45cb750c15ab515c82ddd12eb2`。

作者公式触及131,072个位置，其中884个经BF16舍入保持原值。原记录写作 `W' = W0 - 6 outer(u, mask64 * (u @ W0))`：由正常与重复上下文的表示差定位重复方向，修改两个MLP输出矩阵各64列。实数公式的受限秩一结构不能直接当作BF16存储差分的严格秩一结论。本次使用发布差分，没有重新寻找方向或选择列。

## 方法和成本

7次有限公开HTTP读取取得差分、两个safetensors头部和四个完整张量，共30,272,051 B应用层body、6次重定向，无HTTP自动重试。范围、长度、形状和完整张量SHA均检查。实际线上协议开销未测量。作者apply_edit.py与st_numpy.py保持原字节；未导入Torch或加载完整模型。

成功v2使用Python3.13.18、NumPy2.4.6、单核affinity，CPU上限60/61秒、AS2GiB、单文件32MiB、worker wall240秒。

| 实测范围 | 数值 |
|---|---:|
| 完整退出后child CPU | 1.262202 s |
| worker生命周期最大RSS | 100,196,352 B |
| parent等待worker终态wall | 4.515821451 s |
| parent含两个ZIP收集wall | 4.780630205 s |
| 后续传输重包装CPU | 19.744996 s |
| 后续传输重包装wall | 39.558098649 s |

parent总CPU未测量；上述数值不是GPT搜索、质量评测或全部工程耗时。重包装独立记账，没有新增模型、重建或训练调用。两个ZIP保留全部输入、日志、回执和真实重建输出，tar.xz只是传输包装。

首次v1失败：请求48MiB文件上限，高于provider已有32MiB硬限制，资源设置阶段抛错。原失败来源、输出、退出码及未知计数完整保留。v2只修改资源安装与归档，取请求和继承限制中的较小值，并将完整输出分为两个各不超过32MiB的ZIP。下载、头部解析、原重建、独立散射及科学主体保持不变；原失败未被改成成功，未知计数未改成0。

## 对Hepta的意义

这项复现说明公开局部编辑可以被固定为明确张量、原值、差分、独立重建与结果核验的产物。Hepta仍需绑定实际状态、全局NDU、保护集合、可达动作及失败回滚，才能证明模型效果。作者p50c提供正常行为保护、同范数随机方向及练习集确认的设计参考；迁移须依Hepta实际结构重做。

Pocket4当前Laya/mmBERT参数不能直接视为解析First-Passage/Reset、Call/Put、Belief/Q模块。本轮实际24臂PRICE对照没有正确率收益；公开Qwen字节复现不改变这个阴性结果。

## 交付及归属

Library完整私包保留执行协议、冻结cloud源、首次失败完整包、云端输出tar.xz、收集回执与独立核验。公开Git保留worker、launcher模板、作者脚本和许可、精确RESULT/LAUNCH及根核验。`PROTOCOL_PUBLIC_VIEW.json`去掉云资源账号字段，并明确不是实际协议原字节；实际协议完整字节及SHA留在Library。

- [固定作者仓库](https://github.com/RikiyaT/lm_understand-logs/tree/4d09ba6d6a7e891dd8063974dfe81b3d78e3494f)
- [p50c方法记录](https://github.com/RikiyaT/lm_understand-logs/blob/4d09ba6d6a7e891dd8063974dfe81b3d78e3494f/exp8_math/runs/p50c/readable/notes.md)
- [原编辑函数](https://github.com/RikiyaT/lm_understand-logs/blob/4d09ba6d6a7e891dd8063974dfe81b3d78e3494f/exp8_math/code/apply_edit.py)
- [固定基础模型](https://huggingface.co/Qwen/Qwen3.5-0.8B/tree/2fc06364715b967f1860aea9cf38778875588b17)
- [固定编辑模型](https://huggingface.co/RikiyaT/Qwen3.5-0.8B-weight-space-programming/tree/d1671a178705bcab7644806d23c535517f35723b)

作者脚本保留原MIT许可，日志、数据和网络按原仓库CC BY4.0归属原作者，第三方内容循其自身许可。新增工程核验与作者科学发现分别署明；作者报告准确率不计作本次结果。
