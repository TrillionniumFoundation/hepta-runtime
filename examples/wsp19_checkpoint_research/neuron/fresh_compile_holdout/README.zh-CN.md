# Fresh Q98 holdout：Kaggle CPU 执行包，尚未评分

已准备独立runner、匿名公开source fetch helper、bootstrap和冻结协议。**本地没有生成32个新schedule，没有载入模型进行本阶段评分，也没有提交Kaggle任务。** 原guard_weight_compile的9个交付文件经hash复核保持不变。

## 固定的实验与源码

协议SHA256：`509148b4455b71b0178119812a3087121ac975fe0a02013fed06d9794c662d3d`。

既有研究source绑定 Runtime commit `01487bc6076a23e72d5a447d37a15752ef4efe8b`，prefix为`examples/wsp19_checkpoint_research/neuron/`。绑定在`PUBLIC_RUNTIME_BINDING.json`；评分时不能换成latest。

历史A、TRAIN publics、已保存历史schedule与数学源码，从公开`TrillionniumFoundation/hepta-private-ci`的`5669aa349fde9eb0b6692dbfaa55a1b9897f6e69`、原`tools/hcsn/wsp_native_value_20261105/value_edit/`路径下载。所有文件按冻结SHA256核验，不使用凭据，不上传本地checkpoint。

- 新seed为`202612140098`，OOD偏移`2000000`，16 IID+16 OOD。
- 精确动态schedule排除原64 TRAIN、已保存历史IID/OOD、前阶段全部16schedule及本轮内部重复；忽略id/packet文件名/hash。若重复则整轮失败，不重抽。
- 固定四臂：A、direct ridge、GD20000、compiled QP；全部learned Belief。
- 固定两law：checkpoint stored T/C、原pinned independent CTMC加同一TRAIN-fitted confusion。
- 主指标为各split root Δ均值；逐world保留root Δ、全状态负值计数/最坏Δ、动作变化和hash。32world全部必需，不剔除负结果或失败world。

这是已知有限law内的新随机schedule、单fit测试，不是未知law、新市场数据或多fit泛化证据。

## 新评分前的强制门槛

先按公开pinned源重建旧前8 TRAIN的direct/GD，再按旧LP+minimum-F QP程序重建compiled QP。旧超参数、支持、预算保持原样。QP必须完成JSON序列化重载、旧1004状态原始完整NumpyPolicy forward、零目标/未接受状态动作错误、精确Fraction F-cap、98改动词、旧两law价值hash核验。

三个候选的序列化SHA256还必须与既有声明逐位相同：

| 候选 | SHA256 |
|---|---|
| Direct | `624046187a4d2144dabd92dec970ccb71b47abbd610f6dab2e51c330010c6a4e` |
| GD20000 | `cef17a458b0999eed5e6435ca0c16ca8c2705bdb8e5009ece57e2fc2b349ac32` |
| QP | `c0f827f62727157bb990552e0f8c7edc856c360047b2286c208f6b81736d34bb` |

全部通过后才写`CANDIDATES_FROZEN.json`、生成新schedule和开始评分。BLAS/平台变化导致旧声明失败时写失败收据并停止，不修参数、不调margin，不悄悄改成另一个系数版本。

## Kaggle执行

CPU、Internet开启，Python3.12、NumPy2.3.5、SciPy1.17.0，数值线程1。研究阶段wall预算1800秒；下载和依赖安装另计入完整launcher收据。

根任务发布本目录后得到新的**runner commit**。它与上述旧research source commit不同。执行：

```bash
python kaggle_entry.py \
  --runner-commit NEW_PUBLIC_RUNNER_COMMIT \
  --runtime-commit 01487bc6076a23e72d5a447d37a15752ef4efe8b \
  --output /kaggle/working/fresh_compile_holdout_result
```

Bootstrap先创建artifact根目录并写`LAUNCHER_STARTED.json`，然后才检查Python、下载代码、安装固定依赖、启动子进程。Python版本不符、下载/安装/子进程失败都会在根目录写`LAUNCHER_FAILURE.json`。因此collect能收回失败证据，不会只看到任务退出。

子研究结果在`fresh_compile_holdout_result/run/`，完整成本在根目录`LAUNCHER_RECEIPT.json`，依赖安装输出在`dependency_install.log`。固定参数没有因该失败收据改进而变化。若Kaggle不是Python3.12，应由根任务另设有来源/版本核验的3.12环境层；不得自动降低条件或改seed。

已有匹配环境也可直接执行：

```bash
env OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  python run_kaggle_holdout.py \
  --runtime-commit 01487bc6076a23e72d5a447d37a15752ef4efe8b \
  --output /kaggle/working/fresh_compile_holdout_run
```

可加`--bundle-dir /path/to/public/neuron`从已下载公开bundle读取generic源码，每个文件仍核验hash，历史A仍从公开pinned source取。`--prepare-only`只重建及资格核验，不生成或评分新schedule。所有output目录必须不存在，避免覆盖证据。

## 输出与本地检查

模型、重建checkpoint与约束数组仅在临时`/tmp`树中，成功/失败均清理，不进入`/kaggle/working`输出或dataset上传。可收集项只有generic source、协议、source binding、候选hash、重建/qualification记录、public schedules、逐world结果与全量汇总。

`PREPARATION_CHECK.json`记录语法与旧9文件保持性。`LAUNCHER_FAILURE_PROBE.json`记录一个**模拟Python3.11的失败路径检查**：未执行网络或子进程，机器可读失败收据成功生成，`child_started=false`；没有模型载入、schedule生成或评分。这不是实际Kaggle环境检测。

当前没有新效能结果；source下载可达性、云端数值版本和逐位候选复建仍必须在正式Kaggle执行时过门槛。
