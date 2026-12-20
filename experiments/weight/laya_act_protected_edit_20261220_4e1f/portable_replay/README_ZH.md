# 原 ACT Torch 四臂复放的路径迁移准备

本入口只复制和核对已经执行过的原实验依赖，为另一目录生成明确的新清单。原 `FROZEN_INPUTS.json` 仍保留 SHA `8d9af71c4cd5316121ec024d74f35006132ab36be23296632c6662c6c2abc5c6`，不覆盖它，也不把路径变化称作原协议重现。

原清单绑定 Pocket4 的绝对源码、完整矩阵快照、配置和候选描述路径；直接将文件解压到另一台机器无法兑现这些路径。新增脚本在新目录复制 12 个原输入、5 个原 Python 模块、原配置/候选描述、完整 11 个矩阵分片与其清单，然后只修改新清单的四个 `original_runtime` 路径字段。所有源文件和科学输入字节保持原身份。

## 已执行的准备

首次准备成功，生成 33 个文件，共 2,888,799 字节；完整输出逐字读回与全部输入前后 SHA 核对通过。脚本内部墙钟 0.052650 秒，外层进程 0.152515 秒。新清单 SHA `58320bc9cb0d2031d17ca205b90df64e8ba970f739fda8761f3365688c64ca0d` 绑定这一次具体目录；迁移到其他目录会产生另一个新身份。

准备过程中没有导入 Torch/NumPy/原模型，没有运行实验、测试、网络或 native owner。它不产生第五臂结果，也不重复计算原四臂质量。私包保存原清单、路径变更、全文件清单和执行回执。公开 RESULT 只有匿名计数与身份。

## 在新位置准备

将完整私包解压后，向脚本提供其中实际存在的四个目录。`output` 必须不存在；复制得到普通单链接文件，不能替换为 hardlink。执行示例：

```sh
python -B prepare_torch_replay.py \
  --original-bundle /absolute/path/to/original_torch_bundle \
  --dependencies /absolute/path/to/torch_runtime_dependencies_private \
  --snapshot /absolute/path/to/full_head_snapshot_private \
  --output /absolute/path/to/new_replay \
  --self-sha256 2f925e5d6fb0e42fed06a18feaa38bbad08858fd0943f8d26ed35d1c21cf61c8
```

其中 `full_head_snapshot_private` 必须包含全部 11 个二进制分片，不能误用只有 MANIFEST 的副本。五个原模块必须来自 `torch_runtime_dependencies_private/source`，不能拿回放 helper 代替它们。

准备成功后，如果确实需要重新执行原四臂，应另外配置兼容的 Python、NumPy 和 Torch 环境，记录实际版本与数值后端，使用新的输出目录：

```sh
python -B /absolute/path/to/new_replay/run_torch_validation.py \
  --root /absolute/path/to/new_replay \
  --output /absolute/path/to/new_torch_result
```

这个后续执行命令在本准备事件中没有运行。原实际 Torch 环境是 2.13.0+rocm7.14.0 的 CPU 单线程；没有随包提供其完整解释器/轮子闭包。原四臂包含 20 项既有测试、4 次原 ACT class、4 次原完整三层 norm_report 和原研究门；不同后端产生的数值差异需要如实报告。整个入口只支持固定保存激活的复放，不加载完整编码器，不产生未来数据或线上权限。
