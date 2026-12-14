# 两次实际 Kaggle 执行及资格失败

本目录保留了真实 HeptaRuntime → Kaggle CPU 的 plan、execute、inspect、collect 过程。两次都收回并校验了 artifact；**两次科研协议都未通过资格校验，新 32 个 schedule 尚未生成或评分**。provider 的 `COMPLETE` 与协议通过是不同状态。

| 任务 | 云端执行 | 科研结果 | 已核验 evidence zip |
|---|---|---|---|
| `fit53-q98-holdout-20261214-5177-v1` | Kaggle CPU，私有 notebook，预算 1800 秒 | 默认 Python 3.13.18，在冻结的 3.12 检查处停止；未进入模型重建 | 2450 bytes；`968e7e45e10c1e9c00376ef98f18d3b156de7f11efb14af40d771ff7e97985b1` |
| `fit53-q98-holdout-20261214-5177-v2-py312` | 同一通道，固定 Python 3.12.16 安装层；预算 1800 秒 | Python/NumPy/SciPy 版本通过，原 A 字节正确；direct ridge 重建的参数 bits 不同，按协议在新 schedule 前停止 | 10464 bytes；`840438205add315721005c4a277f224561ee54932325d9c5e2a66a0cc75b32bb` |

## 不同参数身份的定位

第二次的 H 与样本权重摘要和原始 TRAIN 重建一致，targets 摘要不同。原始 A 的头参数摘要也一致。direct ridge 和 GD20000 的最终系数摘要均不同；这已经足以阻止把云端新算出的系数当成同一个候选。

| 项目 | 原先保存的值 | Kaggle v2 |
|---|---|---|
| H SHA256 | `b236553a817b34e98404bfa61082f291221a4f730425a33e485c6f730ca209ca` | 相同 |
| W SHA256 | `4bf83db36448c380c4c539c00e1d3fec6c58a77efe3dae54095ff0ea41493a6d` | 相同 |
| targets SHA256 | `bb37870dc904f44a9f939b2e9824dd8c5e949a5cf3d40a54d150478da0818c63` | `547260f2ba6d109b21c7f59432c388ed95471a54ee5b9dc2870bb184c2375a3b` |
| direct ridge checkpoint SHA256 | `624046187a4d2144dabd92dec970ccb71b47abbd610f6dab2e51c330010c6a4e` | `842f06aac7d5e30930c56f97f0855d152d383b9413b5726d2f86c773e7964e70` |

这项比较来自已收集的旧 TRAIN 拟合收据，不涉及新 holdout 质量。现有证据不能把底层原因唯一归于 BLAS、libm、CPU 或某一编译器设置，不能据此宣布某种平台已被证明有缺陷。

## Python 修复层及来源

v2 没有改动原实验 runner、seed、优化系数、资格门槛或任何模型参数。它只从 Astral 的不可变 `20261211` release 下载 CPython 3.12.16 安装包，校验 archive SHA256，再检查实际解释器的完整版本。

下载包 `cpython-3.12.16+20261211-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz` 的 SHA256 为 `cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56`，实际下载 31012386 bytes。云端观测解释器为 `3.12.16 (main, Dec 11 2026, 14:14:00) [Clang 23.1.3 ]`，可执行文件摘要为 `869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff`。

官方项目文档与发行证据：

- [Python Build Standalone 文档](https://docs.astral.sh/python-build-standalone/)
- [固定 release](https://github.com/astral-sh/python-build-standalone/releases/tag/20261211)
- [该 release 的文件与 SHA256](https://github.com/astral-sh/python-build-standalone/releases/expanded_assets/20261211)
- [CPython 3.12.16 上游发行说明](https://www.python.org/downloads/release/python-31216/)

## 准备任务的未知状态对账

最初的 task-owned 准备进程出现 `launch_unknown`，两次查询未找到远端 job 目录。随后按原 job identity、request digest 和 launch lock 调用了原生 `retire_unobserved`，收到 `future_original_launch_fenced=true`。历史执行结果仍记为 unknown，没有把缺失目录解释成历史副作用为零，也没有重放原请求。

封存成功之后才在另一个 task-owned 路径创建目录和 source，并进行实际 Kaggle plan。全部 cloud submission、source SHA、manifest 和 collect 日志保留在本地原始收据中。公开摘要去除了账户详情，见 `PUBLIC_EXECUTION_SUMMARY.json`。

## 后续边界

另行冻结的 `fresh_compile_holdout_v3/` 使用完整摘要约束的 sparse expected-old/new hex 程序，保留原四臂 bits，再加入一个在旧 1004 状态独立封存的正 margin 臂。它属于明确修订后的五臂实验。无论 v3 后续结果如何，本目录记录的 v1/v2 资格失败都保持原样。

公开文件限于 generic transport 源码、冻结声明、来源说明和汇总。原始远端回执及下载 zip 没有加入发布 allowlist；其中也没有完整模型数组。
