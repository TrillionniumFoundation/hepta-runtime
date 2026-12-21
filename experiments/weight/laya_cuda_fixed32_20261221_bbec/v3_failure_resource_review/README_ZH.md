# Laya CUDA 固定 32 行：V3 实际失败、资源契约与 V4 预检草案

## 结论与证据范围

2026 年 12 月 21 日的 V3 Colab 执行在下载完整基座时失败。任务已收集并释放运行时，模型没有加载，前向次数为 **0**。这次结果不能用于判断 adapter 质量、NOOP/CYCLE 数值差异、跨后端等价性或 NDU 收益。

实际失败原因可以由两层证据同时定位：内部下载收据记录 `OSError: [Errno 27] File too large`，外层运行器 stderr 记录对整个脚本设置 `RLIMIT_FSIZE=(33554432,33554432)`。下载中的 `model.safetensors` 最终恰好为 33,554,432 B，而固定清单要求 643,835,514 B。另一个尚未下载到的 tokenizer 文件为 34,363,188 B，同样超过这一限制。[证据：V3 ZIP 的 `DOWNLOAD_WORKER_STATUS.json`、`BASE_DOWNLOADS.json`、`BASE_FILES_AFTER_DOWNLOAD_PROCESS.json`，收集到的外层 `logs/stderr.log`。]

完整失败归档已经单独冻结，后续资源审阅不会覆盖它。新补充包保留资源源码摘录、原始只读工具回执、纯预检实现、17 项资格结果及本报告。原 V1/V2/V3 源码、协议、科学守卫与权重均保持原字节。

## 实际执行与停止位置

V3 固定 assembled source SHA-256 为 `2dab45b2be6cdc04a90e9a837148e7772e669b58d1a2370e9c5ccf5ef4eb2931`。原计划包含 32 个 NOOP、32 个 CYCLE 和 2 个重复对照。实际只完成纯输入检查和依赖准备，未启动 scientific worker。[证据：`DRIVER_STATUS.private.json`、四个 dependency/laya 阶段回执，完整 ZIP 成员集。]

| 已发生的阶段 | 返回码 | Wall 秒 | 子进程 CPU 秒 |
|---|---:|---:|---:|
| dependencies_resolve | 0 | 6.615093922 | 5.897235 |
| dependencies_install | 0 | 22.629378177 | 20.825630 |
| laya_resolve | 0 | 1.206598731 | 0.884743 |
| laya_install | 0 | 1.004428779 | 0.791254 |
| base_download_worker | 1 | 1.404492945 | 0.348148 |

以上各行来自对应的 `*.result.json`。Driver 自身 CPU 为 0.076287840 秒，wall 为 32.964881989 秒。已观察到的 driver 加子进程 CPU 合计为 **28.823297840 秒**。下载 worker 内部另外记录 CPU 0.223285835 秒、wall 1.124427093 秒；这两项属于下载子进程的内层计时，**不再叠加进总 CPU**。

Driver 从纽约时间 14:28:06 运行至 14:28:39。Router 终态为 `COLLECTED`，`compute_succeeded=false`；释放收据为 `phase=released`，确认时刻为纽约时间 **14:31:13.936494**，即 `2026-12-21T19:31:13.936494+00:00`。已分配过一次运行时，不能把零前向解释为没有占用云资源；账单 GPU 秒数未获得。[证据：外层 `router-receipt.json` 的 outcome、run 和 release receipts。]

V2 的历史记录仍为 `PLANNED`、`effects={}`。它没有执行科学任务；不能因为租约时间经过就把该已存记录改称 `EXPIRED`。

## 下载与依赖结论

`encoder/config.json` 的 1,938 B 下载已完成并通过完整 SHA 校验。基座文件只保留了 33,554,432 B 的下载前缀及逐段收据。前缀 SHA-256 为 `ba9fad9ce099e08e25edda79c87b6d4e843e145ab22de0eeec8e718766740580`；它不是完整模型 SHA，完整基座校验没有通过或完成。

四个 pip 准备阶段返回码均为 0。固定的直接依赖为 transformers 5.20.2、tokenizers 0.23.1、NumPy 2.3.5、huggingface-hub 1.31.0、safetensors 0.8.0 与 laya 0.3.28；解析器的完整 wheel 哈希计划和所有传递依赖版本保留在原 ZIP 中。Laya 安装日志只有目标 `deps/bin` 已存在的 warning，返回码仍为 0。实际 provider Torch 的 distribution metadata 为 `2.14.1+cu130`，位于 Python 3.13 环境；本任务尚未导入 Torch、Laya 或执行模型加载，所以这不是依赖 API、GPU 或 FP32 数值兼容性证明。

## 正式资源契约审阅

只读审阅了实际安装的 router、dispatcher 和当前 scientific release，没有创建或更新计划，没有改变配置，也没有追加云端执行。

| 正式入口或约束 | 已观察到的源码规定 | 对本次完整基座的影响 |
|---|---|---|
| Router `plan --help` / `hepta_compute_adoption.py` | 无独立 input-file size 参数 | 不能通过现有 plan 参数声明大输入文件预算 |
| `resource_profiles.py`，9–16 行 | 仅 legacy 600 秒/32 MiB 与 research 3600 秒/128 MiB 两个闭合契约 | 128 MiB 仍小于基座文件 |
| `remote_runner.py`，92–101 行 | payload 的 artifact/output 最大为 128 MiB | 任意增大请求不会通过现有验证 |
| `remote_runner.py`，236–239 行 | 用 `max_artifact_bytes` 设置脚本的 soft/hard `RLIMIT_FSIZE` | 输入写入预算与产物预算相连，缺少独立输入文件预算 |
| `hepta_colab.py`，100–103 行 | Profile 的 artifact 上限为 134,217,728 B | 不能把大于该值的 profile 当作现有合法配置 |
| `release_dispatcher.py`，54–55、184–189 行 | 禁止调用者覆盖 profile；submit 无输入大小参数 | 不存在已观察到的调用者自由扩容入口 |
| `colab_private_protocol.py`，18–25 行 | 私有输入单文件 4 MiB、合计 8 MiB，CPU/60 秒契约 | 不适用于本次 T4/完整基座任务 |
| Router `colab_private_plan`，344–347 行 | 私有输入必须显式 Colab CPU、固定 60 秒 | 不能把该接口改作本次 GPU 输入阶段 |

这些结论绑定所审阅的源码字节，具体 SHA 及摘录在公开投影的 `RESOURCE_POLICY_EVIDENCE.json`，完整远端只读回执在私有补充包。审阅没有发现当前路由可合法支持本任务的配置。选择已有 research profile 仍不够；本次没有修改其 128 MiB 上限或其他保护机制。

## V4 最小草案与资格结果

草案只在原 driver 的 `install_private(...)` 之前增加输入大小检查：读取继承的 `RLIMIT_FSIZE`，与固定五文件清单的各个完整长度以及独立保持 32 MiB 的证据产物预算比较，保存 `RESOURCE_PREFLIGHT.json` 后决定是否继续。它不调用 `setrlimit`，不改变软硬限制，不下载文件，不更换加载方法，也不改变任何模型、适配器、重复对照、norm 或数值守卫。

**17/17 纯检查通过**，覆盖实际 32 MiB 拒绝、精确边界、低一字节、模拟的充分文件限额、软限制不足而硬限制较大、无限值、非法类型与缺少文件等情况。当前 32 MiB 会明确列出 `model.safetensors` 和 `tokenizer/tokenizer.json` 为不满足项。检查 CPU 为 0.095010037 秒、wall 为 0.095527709 秒；模型前向、云调用和依赖安装均为 0。此资格只证明提前拒绝逻辑，不是云端复试或模型兼容性结果。

草案 body SHA-256 为 `148b29f968117ffbaf108c62ac5fce48f3628cb4ce36bd230b5f0fe74f783485`，名称明确为 `cloud_program.v4_PROPOSAL_NOT_FROZEN.py`。它尚未形成可执行云端协议，`ready_for_cloud_launch=false`。

下一次科学执行的必要条件是正式支持完整固定输入的合法运行场所及其新协议，或由资源契约拥有者提供经过审阅的独立输入预算/预置输入机制。需要保证完整基座 643,835,514 B、tokenizer 34,363,188 B 和其余三个文件都可完整读取并通过原完整 SHA，而证据产物预算仍为 32 MiB。该条件尚未满足。Root 将单独检查已配置的其他合法 GPU 资源；本补充工作没有启动 science。

## 已冻结的归档身份

| 文件 | 字节数 | SHA-256 |
|---|---:|---|
| 实际 Colab V3 ZIP | 321,914 | `62de5de70514a159120ad198a9a4496f888589fe55bc221cd54ddbd20b65599d` |
| V3 完整失败归档 | 10,601,602 | `3a51d9b145dd0e38f4cc77e040aa278517a44d68408e0796a242f2afe30be64e` |

实际 V3 ZIP 为 31 成员、展开 867,155 B，CRC 和内层每文件 SHA 均通过。完整失败归档为 668 成员、展开 18,667,656 B，完整成员集、CRC 和每文件 SHA 均通过；完整归档的含义是证据闭合，科学结果仍为失败。
