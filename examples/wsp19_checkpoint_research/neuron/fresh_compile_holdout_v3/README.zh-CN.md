# fit53 新 32 个 schedule：v3 精确参数传输协议

本目录是一个明确另行冻结的 **v3 实验**。原 v1/v2 并未通过资格校验，不能把后续成功改写成原协议成功。新的 32 个 schedule 在本目录冻结时仍未生成或评分。

## 为什么修订

第一次真实 Kaggle CPU 任务走完 HeptaRuntime 的 plan、execute、inspect、collect，但 Kaggle 默认 Python 3.13.18 不符合原协议的 3.12，因而在模型重建前退出。

第二次安装了 SHA256 固定的 Python 3.12.16，并通过 NumPy 2.3.5、SciPy 1.17.0 版本检查。公开原始 A 的原始字节摘要正确，但重新拟合 direct ridge 的 checkpoint 摘要是 `842f06aac7d5e30930c56f97f0855d152d383b9413b5726d2f86c773e7964e70`，与封存的 `624046187a4d2144dabd92dec970ccb71b47abbd610f6dab2e51c330010c6a4e` 不同。运行按原协议停止；新 schedule 没有生成。

已有证据把差异进一步定位到数值路径：TRAIN 的 H 和样本权重逐位摘要相同，target 摘要不同，最终 ridge/GD 系数也不同。现有记录不足以唯一归因于 BLAS、libm 或特定 CPU 指令，因此本修订不假定已找到了唯一底层原因。

v3 将已经选定的参数直接作为稀疏程序传输。每条编辑具有允许的 Q147 坐标、预期旧值和新值的 `float.hex()` 表示；应用后必须通过完整 canonical checkpoint SHA256。它不重新求解、训练或按测试结果调整参数。

## 固定五个臂

| 臂 | 相对 A 的变化词数 | canonical checkpoint SHA256 |
|---|---:|---|
| A | 0 | `a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2` |
| direct ridge | 147 | `624046187a4d2144dabd92dec970ccb71b47abbd610f6dab2e51c330010c6a4e` |
| GD20000 | 147 | `cef17a458b0999eed5e6435ca0c16ca8c2705bdb8e5009ece57e2fc2b349ac32` |
| 原 compiled QP | 98 | `c0f827f62727157bb990552e0f8c7edc856c360047b2286c208f6b81736d34bb` |
| positive margin QP | 98 | `56ce773e13bfa97e8a35266dacb1b222b24380195967adaa8b89e839274f4ad2` |

A 的**原始输入字节**摘要另为 `608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937`。原始 JSON 与 canonical JSON 的字节身份不能混为一谈。

前四个臂的参数 bits 保持原样。第五臂在旧 1004 状态上独立封存，针对原先观察到的近乎平分动作分数，把全部可编辑 Q 比较都设为正 margin。其选择没有接触任何新 32 个 schedule 的质量结果，原四臂没有被替换。

## 发布与资格边界

本目录的稀疏程序只来自已经公开的**合成 fit53 A**及其封存研究候选，不是 live pocket4 私有模型。没有完整 checkpoint 或私有 Kaggle 数据集上传。全部原始公开输入仍从固定 Git commit 下载并核验；临时完整模型只保存在进程内存或 `/tmp`，不进入输出 artifact。

两种 compiled 候选在云端都要经过原始完整 `NumpyPolicy.predict`、合法 action mask 和原有 tie rule 的旧 1004 状态校验。positive margin 候选必须满足全部目标动作、旧保护状态与当前 baseline 的保持性、98 变化词、精确平方 F 范数上限 `1.006604115`，以及最小实际可编辑分数间隔至少 `2^-25`。失败会在新数据生成前终止整个运行。

原 compiled QP 若在当前数值环境下动作偏离，会被标为 `inadmissible_diagnostic_arm`，并保留在全部新测试中。不能删掉这个失败臂，也不能把它称为通过了参数编译资格。旧 law 的 exact rational value hash 比较另行报告；当前数值环境中候选与目标 policy 的逐位 value 一致性单独校验。不同浮点 law 字节不会被默认为相同的精确有理 law。

## 数据和指标保持不变

沿用原协议 seed `202612140098`，OOD 偏移 `2000000`，16 IID 与 16 OOD，同样的动态 law 字段、抽取顺序、状态上限和去重规则。重复时整次失败，不重抽。旧 64 TRAIN、历史 IID/OOD、已暴露的 16 个 schedule 和本轮内部重复都排除。

每个臂仍只用 learned Belief，并在 learned stored T/C 与既有 independent CTMC 两种 law 下评价。主指标是分 split 的 root utility 相对 A 变化；同时报告每 world root 变化、全状态负变化数、最坏变化、动作变化及 value/action hash。保留全部 world 和全部臂，失败或负结果照常报告。

这只是在已知合成 law 下、单个既有 fit 的新 schedule 检验，不是实盘、未知生成 law 或跨独立模型 fit 的统计结论。

## 可复现执行

`kaggle_entry_v3.py` 从指定不可变公开 commit 下载所有代码和稀疏程序，并检查写死的各文件 SHA256。其调用形式为：

```sh
python3.12 kaggle_entry_v3.py \
  --runner-commit FULL_PUBLISHED_V3_COMMIT \
  --runtime-commit 01487bc6076a23e72d5a447d37a15752ef4efe8b \
  --output /kaggle/working/fit53_v3_result
```

实际 HeptaRuntime payload 在隔离临时目录安装固定 Python 3.12.16，并将早期失败收据或完整结果打包为声明 artifact。实验入口在旧资格、候选摘要封存之后才允许调用新 schedule 生成函数。

本地准备只做了四个 sparse program 的精确 whole-checkpoint roundtrip、旧值/越界保护拒绝，以及旧 1004 状态的原始 forward 验收。新 schedule 生成与评价函数在该本地准备进程中被替换为直接抛错的 stub；没有本地新 holdout 评分。完整准备收据见 `LOCAL_PREPARATION_RECEIPT.json`。
