# Desktop SCAN 300 秒超时：源码归因与一次线程修订

## 已建立的事实

原直接 CLI 尝试 H `1a27d6e4940-10ced-1fb3d` 的控制和回收通过，但程序被上游300秒时限终止。根节点读回的94字节 stderr 的 SHA256 是 `c33e9f4c0b3d4dce9c35ca07b97ca50ed381badc07dc81aec81a2b6c07db31c3`，原样为 “weightcode: the program failed: the program did not return within 300 seconds and was stopped”。命令与回收305.68818秒、子进程 CPU304.38839秒都来自已完成收据；本审查没有另起探针或测量。

固定官方 [CLI 源](https://github.com/Gen-Verse/WeightCode/blob/297c24db4b63c09a78d3552ac5f90865eaf95c9a/weightcode/application/cli.py) 的 `main()` 设置 `--threads` 环境后，`reproduce()` 另行硬编码 `threads=4`。原 [runner](https://github.com/Gen-Verse/WeightCode/blob/297c24db4b63c09a78d3552ac5f90865eaf95c9a/weightcode/sandbox/program.py) 经 [isolated_environment](https://github.com/Gen-Verse/WeightCode/blob/297c24db4b63c09a78d3552ac5f90865eaf95c9a/weightcode/sandbox/host.py) 把这个4重新写进子进程 OMP/OpenBLAS/MKL 环境。因此只改 CLI 参数为1不足以改变核心程序的配置。

## 仍不能宣称的因果结论

单 CPU 与多计算线程可能导致调度、同步或自旋开销；实际启用线程数、热点分布、已完成 forward 数没有被原日志测量，不能把这些当成事实。模型源还显示这不是很小的计算：四层、宽128、59位置、4个注意力头、512宽前馈，全 float64，然后一次转 float32。由矩阵形状算得每行约50,016,896个稠密点积乘法项；原程序完整成功路径15195行对应760,006,734,720项，尚未计归一化、softmax、复制等。这个静态规模本身也可能超过300秒。

作者程序首次 `print` 位于全部 no-jump grammar forward 之后，所以空 driver stdout 不能区分卡在哪次 forward。程序没有已确认的死循环证据。本包不增加跟踪 forward、删诊断 forward、改 batch、延长时间或转换到其他数值库。

## 单变量可证伪修订

新 `reproduce_threads1.py` 用原公开 API：`scan.run(out, UnisolatedRunner(python=sys.executable,memory_bytes=8*2**30,threads=1))`。父进程和原 runner 的三个数值线程环境都固定为1。原 `scan.run`、原 program、forward、data、test/experience 构建、batch、300秒程序时限完全不变。原 API 默认值与 CLI 无额外选项的调用一致。

单 CPU0、4GiB H 内存、8GiB AS、350/351 CPU、300/360/420秒分层时限与原 pidfd/subreaper 回收逻辑保留。唯一新尝试使用 create-only `attempt_threads1_v3` 和 `paper_out_threads1_v3`。下载输入仅从旧精确 ASSET_RECEIPT 复制原字节；旧 `paper_out`、旧 timeout 收据和原 v1/v2 源不被覆盖。前后对原输出清单全量哈希，以实际证据证明该次尝试未修改旧输出。

线程变化可能改变 float64 归约以及最终 float32 权重。成功必须重新满足原 full child SHA、test/experience/program SHA、257 changed words、全部新旧评分和回收门。权重哈希不同，即使精度相同，也不能称原结果精确复现。若再次超时则保留本次失败，不自动增加时间、线程或替换算法。旧 CLI 失败永远保持为失败。

## 交付与范围

14源件的完整包可 create-only staging；7个 Python 文件只允许先做静态 AST 解析。源准备阶段0 H、0模型、0forward、0梯度、0DP、0测试、0 ref更新。请求与源 seal 已固定，尚未执行。旧 PROTOCOL 原文作为历史保留，新 THREAD_AMENDMENT 明示本次覆盖项。原数值审计仅参数化输出路径，所有科学比较规则通过反向文本还原检查一致。

这是一个公开作者程序的独立数值线程适配尝试，不是原 CLI 无修改运行成功，也不是 GPT 再次发明该编辑、自然 Hepta 缺陷改善或新的 holdout。原 source/type pins 与本报告的静态规模计算均在 STATIC_MECHANICAL_REVIEW 中可复查。
