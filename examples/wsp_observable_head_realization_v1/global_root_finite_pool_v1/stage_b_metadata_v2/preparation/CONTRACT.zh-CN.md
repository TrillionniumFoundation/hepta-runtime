# Stage B 依赖修复与单次元数据合同 v2

保留 v1 缺 threadpoolctl 的实际失败：H job 1a27a47194d-10ced-1dbce，完整原件 runtime blob 4bc22112127b993ecb0554c6479191ddaf3e502a。v1 与 Stage A 的短暂时间重叠依原日志记载，不声称完全独占 CPU0。

固定官方 joblib/threadpoolctl 3.6.0 commit d5bf10bcf90d9a8a315fe9496fb1bc97007d2fea；保存完整单模块、BSD-3-Clause LICENSE、pyproject 和 README。仅调用 threadpool_info()，不调用线程限制/切换 API。当前 Linux OpenBLAS Getter 查询使用已载库；官方导入可能 setdefault 设置进程 KMP_DUPLICATE_LIB_OK=True，如实报告前后值，不修改官方源码，不称无进程副作用。未修改原 deps 或系统配置。

新的 stage_b_metadata_v2 独占 mkdir，文件 xb+fsync。子入口逐字验证原 28 文件 seal；仅新 support 目录保存四官方文件与 provenance，未来 B explicit dependency_paths 加 support+原 deps。旧失败目录不动。

先核实际 A OWNER_RESULT 799B/1356c16570d3c50721379aba9b1ae35a5ef7171243a6fba98c0a8a2980148f44 确认 succeeded/reaped。一次既有 describe_runtime.main，核原 Python21233840B/869ff4b1...、NumPy2.3.5/core、单一原 OpenBLAS image/线程1。CPU0、AS512MiB、CPU10秒、子 alarm15；接受子耗时<14秒，父 wait18+reap2、H25。父子上界分别记录，不把异步 H 回执当科学通过。

零 Hepta 数组、forward、DP、solver、HIA、重新资格。ast.parse 新 wrapper 一次是纯语法检查。root 已授权 A reap 后一次修复 metadata；Stage B 科学仍未 GO。失败/未知保留原请求与目录，禁止自动新 key 重试。科学源码/算法/12点不改。
