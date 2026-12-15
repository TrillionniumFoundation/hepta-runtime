# 原曝光目录字节归档：独立 v2 修订

v1 的保留程序在元数据检查处报 `KeyError: original_occurrences`。错误来自本归档程序对两个原有 schema 的混用，并非原目录生成失败。根节点报告原 H 作业前缀为 1a27af3fbf8、exit 1；完整作业/失败原件由根节点保留，本包不臆造其完整 ID 或失败文件 SHA。

已完整读回并逐 SHA 复核的原 RESULTS（1847 B，751cfeee…2050）使用 `original_public_occurrences`；原 CATALOGUE_CERTIFICATE（3888 B，30c44837…f39e）使用 `original_occurrences`。两者均为 4160；unique=3376、duplicate=784。四份原小控制记录在 SCHEMA_READBACK 中保留完整文本，12 项元数据条件已通过。该检查没有解析 catalogue 逐行内容，也没有重新生成签名、世界或历史集合。

v2 只作以下改动：

- 明确核两个原 schema，并分别读取正确的计数字段；不增加别名 fallback。
- 为本次保留创建独立的 `wsp_history_catalogue_retention_20261215_5177_v2`、source_v2、request schema v2 和新归档操作 key。
- 更新所有源码/请求/carrier SHA 与修订说明。

原 PINS.json 逐字不变：7455 B / 232c599ba1182c9e895ca626fe0041611dfdc9765fe3376e24359965ee68a1c5。仍只复制同 17 件既有原件，总 4,427,610 B；同 ZIP_STORED 规则，逐成员回读及整体 SHA。v1 原目录、失败与部分 ZIP 都保留，不覆盖、删除或改成成功。

预算不变：1 CPU / 128 MiB AS / CPU 10 秒 / 工作 20 秒 / alarm 25 秒 / H outer 30 秒 / 32 MiB 磁盘准入。0 HTTP、0 原 91 对象重新读取、0 signature scan、0 seed/world/model/DP/solver。只进行一次新的字节保留，不重做已完成的目录实验。

沿用原 binary_write create-only carrier 和原 H bootstrap，仅改上述身份/路径及 carrier pin。v2 尚未上传 carrier、未派发 H；需根节点审阅后按原固定请求执行。bootstrap 的执行方式未更改。Python AST 尚未在本次离线执行器重新运行，不把旧 v1 AST 检查计作 v2 验证。
