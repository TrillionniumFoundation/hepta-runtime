# ABI v2清单更正（数学与target不变）

原v1完整源码和已审ABI保留于 retained_source_v1/，其SOURCE_ONLY地位不变。

原foreign_buffer_exports的aggregate tuple误用了workspace大小128。
固定compiler hepta/hia_native_byte_abi.py 65393efd9d0fee950b45e06976f07c917e77843ad6ba151e39f20c763e54be39
的 emit_wrapper 对每一个借用范围的length分别执行 extent 上限门。
因此v2仅将 layout.py 中该tuple改为：
("wsp_rank_aggregate", AGG_OUTPUT_HEADER + MAX_STATES * AGG_RECORD_BYTES)，即10400。
cut的1040不变。完整导出清单不变；算法、参考、24+16例及资源不变。

三范围C ABI仍uint64_t(void*,uint64_t,void*,uint64_t,void*,uint64_t)。
borrowed ABI高32位必须0；低32位由Core返回。aggregate实际input≤10272，
output≤10400，workspace128，均在10400内。超extent的wrapper拒绝不触碰caller；
本固定40例只用合法活分配中不超过manifest上限的有界输入。

本清单不修共享live安装，也不将128B v1清单追认为已获资格。
