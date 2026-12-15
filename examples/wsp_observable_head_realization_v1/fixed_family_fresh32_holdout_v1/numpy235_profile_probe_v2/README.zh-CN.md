# v2 派发前工程修正

v1 没有派发，完整源和 manifest ad2802c2cc8d9296b46d1fc413e34a1d644966a9 保留。进程 RLIMIT_FSIZE 改为 64 MiB，容纳固定约16.6 MiB wheel、NumPy core 和 BLAS 原文件；Evidence 仍严格每件 1 MiB、总 4 MiB。libpython 映射如实允许 0 或 1 个：0 时报告未观察到独立映射，不宣称已证明静态链接，不捏造共享库；完整固定 Python ELF 始终必核。新 namespace/request v2，旧 v1 禁止派发。

# 新的隔离 NumPy 2.3.5 profile 探针（仅源，未执行）

## 本次要关闭的具体缺口

已完成 Colab QUALIFY 的原 18 项纯资格保持 PASS，不重复。其原 NUMERIC_METADATA 明确记录 Python 3.13.18、系统 NumPy 2.4.6、threadpoolctl 3.8.0。冻结的 EVALUATE 要求 NumPy 2.3.5；因此 2.4.6 不能填入 2.3.5 的契约。原 65 成员/147908 字节、两整文件及独立原字节审计已经完整保存：private manifest 81a35707d9b1cc9a488c71a8726c5861e6c5ff24。此探针不覆盖、改名或重新解释旧观察。

本包只有新源与已有三份定义源。当前 wheel 下载、安装、provider 计划、资源分配、元数据探针、资格重跑、模型、种子、世界、DP、native WSP 调用全为 0。source/protocol 供根节点审阅后，沿已安装 HeptaCompute 管理入口产生一次新的 request；不是旧 QUALIFY 或旧失败上传的重放。

## 隔离方式和来源

只接受官方 PyPI 的普通 cp313 Linux x86_64 NumPy 2.3.5 wheel，完整 SHA256 为 11e06aa0af8c0f05104d56450d6093ee639e15f24ecf62d417329d06e522e017。不是 free-threaded cp313t。固定 URL 与 32 MiB 下载上限在 WHEEL_PINS.json。页面只给约数时，不把约 16.6 MB 伪装成精确字节数；实际下载结束记录完整长度，完整 SHA 是硬准入。

threadpoolctl 也采用官方 3.6.0 pure-Python wheel，SHA256 为 43a0b8fd5a2928500110039e43a5eed8480b918967083ea48dc3ab9f13c4a7fb，独立 1 MiB 下载上限。PyPI 的发布来源对应 joblib/threadpoolctl commit a8d725810a5a77a48f843b1000c3e07497590a15。这样不依赖当前系统 3.8.0 的未绑定代码。

每个固定 URL 最多一个 HTTPS GET，不跟随重定向、不重新解析依赖、不重试。whole SHA 通过后，核完整 ZIP 目录、CRC、逐成员 RECORD SHA256/大小、WHEEL/Name/Version/ABI/许可；不运行 pip/setup/build。只把允许的 package/dist-info/libs 名称写入新的 task-owned isolated_site。无 .pth/pyc、符号链接或目录搬迁 hook。完整许可证、METADATA/WHEEL/RECORD 与成员身份进入证据。没有全局卸载、升级或 system site 写入。

## 实际将调用的原函数

保留三份原文件逐字身份：original.py（76932656…）、common.py（eff0bd00…）、limits.py（83285143…）。唯一调用 original.numeric_profile(np, expected=None)。不调用同文件的 definitions/load_context/original_inputs，不读 Actor、weights、truth NPZ 或任何世界。

唯一 fresh child 使用固定 Python ELF，参数 -I -S -B。-S 关闭系统 site 与启动 .pth；显式只添加隔离依赖和三文件定义闭包。检查正常 CPython 3.13.18/SOABI/非 free-threaded、Linux x86_64 little/64 位；CPU0、六个线程变量均为 1。NumPy/threadpoolctl 的实际模块位置、核心与每个报告的 BLAS 镜像必须落在隔离 target 且匹配已核 wheel 成员。导入后再次完整哈希 target，避免只检查版本字符串。

原 numeric_profile 返回完整 NumPy core 和所有 threadpool 镜像字节 SHA、线程/affinity 等。额外记录 Python ELF、独立 libpython 映射数量（0 或 1；存在则全哈希）、SOABI/EXT_SUFFIX、libc、threadpoolctl 源及依赖来源。这里只说明所观察的数值库和入口身份，不能证明整个 OS/BLAS 在任意浮点程序上的误差，也不把 manifest SHA 冒称 OCI/compute image digest。

## 资源、输出和错误

child：1 CPU（CPU0）、1 GiB AS、单文件进程 FSIZE 64 MiB、CPU soft/hard 30/31 秒；元数据验收 100 秒、alarm/收尾 120 秒。owner wait 125 秒，超时立即 kill 整个 child process group、最多 5 秒 reap；管理层 timeout 180 秒。两个下载共最多 33 MiB、解包总最多 129 MiB；开始前至少 256 MiB 可用空间。source packet 256 KiB 上限，证据 4 MiB、归档 6 MiB逻辑上限。

只声明 FRESH_NUMPY235_PROFILE_EVIDENCE.zip 和 FRESH_NUMPY235_PROFILE_RECEIPT.json 两个用户 artifact。包内有 source、intent、child/owner、完整数值 profile、wheel/许可身份、实际计数、失败（若发生）。实际 wheel 和 isolated_site 留在 task 目录，不塞入结果 archive。该目录可能随受管理 runtime 回收而消失；不能据一次 metadata 成功声称依赖已永续部署。

已知失败保存同一 attempt，不自动生成新 key。只有元数据成功状态 OBSERVED_PROFILE_REQUIRES_ROOT_REVIEW；它不是 FREEZE/ENTROPY/EVALUATE 的授权，也不是科学成功。系统级终止/磁盘拒写可能使最终 artifact 不完整，此时只能报 unknown/failed，不能补造 COMPLETE。

## 之后的最小接线

根节点按现有 managed private-input schema 挂载本包的 SOURCE_PACKET.json（精确 SHA 在模板），已有管理 guard 产生 OWNER.json。cloud_entry.py 只调用一名 child，不调用 SDK。正式 plan/execute/inspect/collect 仍由已安装入口管理，旧 request IDs 不重用。本包的 PRIVATE_INPUT_REQUIREMENTS.json 只是输入契约，不伪装成已实现的新 SDK schema。

成功后先完整读回并根审新 NUMERIC_PROFILE，再把它冻结为 root-observed-runtime-manifest。无需与旧 ROG Python/BLAS 完全相同，但未来 EVALUATE 必须重建同一 wheel target 并在任何种子/模型之前匹配这个实际 profile。新 runtime 若不匹配，拒绝执行；不把旧 18 资格再运行一次当作这个数值契约的替代。

## 来源

- https://pypi.org/project/numpy/2.3.5/
- https://pypi.org/project/threadpoolctl/3.6.0/
- https://github.com/joblib/threadpoolctl/tree/a8d725810a5a77a48f843b1000c3e07497590a15
- 原 source31 manifest：Runtime 8f4e6862b5429356cceb96084c0a7d4f28daf42b。
- 原 managed plan/install locators：08975980fd6eff1effe0b2c5a23c996fdfe5e0c6 / bf74bd5af9d89245147151ebab7ad6d08c58b83a。
