# P1 完整恢复与作者静态自审

**这是作者自审，不是独立评审，也不是编译或测试资格。**

已从现存 functions stores 恢复全部九件原源文件、原 PUBLICATION_MANIFEST.json 和两份原发布分片。此前缺失七件只是使用了错误的 store 前缀；实际完整资料保存在 `p1_owner_*`，核心两件则为 `p1_owner_route_*`。本次没有重建或改写逻辑。

最终源目录：

`/workspace/scratch/51771058d29e/pending_sources/wsp_hia_runtime_bridge_p1_v1`

九件原源逐字与已上传 blob 的 bytes/SHA 相符。原 Q26 request 和 admission 是没有末尾换行的单行 JSON；恢复时保留其 1,236 / 436 字节及原 SHA，没有 trim 后冒充原件。原 manifest SHA 仍为 `4214f9abcbf8799fbac1cd706c6dab1fc78f5e1dd39ee3d5dc2d674de4979a1b`。

作者逐段复读核心、22 个测试源码、两份 fixture、dev shim、README、接线合同、资格计划及来源审计。在纯 metadata-route 的声明范围内，没有发现新增阻断项：原四字段和已安装 wire 字节不变；timeout 不进入 params；完整 catalog 先验；admission 精确绑定；UNKNOWN 只观察原 key；历史 job 不随当前 profile 重定向；新的 effect 仍须当前 profile 与原快照相等。

需继续保持实际接线边界：`prepare` 只做准备，不能直接拿其返回值启动进程；正式 owner 必须使用 `decide` 和原 durable journal 的 effect 前 reservation。安装源码/路径/CPU affinity/RLIMIT 与原 writer/generation fence 仍需真实接线，不能由哈希字符串代替。模块没有 MCP 注册或 engine resolver，也没有 scientific PASS。

22 个 Rust 测试仍全部未执行，Rust parser/compiler/format/clippy/nextest 均为零。此次仅作原文阅读、字节长度/SHA、版权/缩进及测试声明数量检查；没有把源审写成运行通过。

环境定位的五件文件也原样复制到：

`/workspace/scratch/51771058d29e/pending_sources/wsp_runtime_existing_environment_v1`

两个包合计 17 件本地文件已读回逐项验证，回执 `RESTORE_RECEIPT.json` 为 5,857 B，SHA `c19ab22fa3fe85aad631862b13566aff10580580a8c24e4eb1e39ac101c8f256`。环境 SOURCE_PART 为 28,698 B / `fab9dccd3567d755ab5274699230d21d6accc5f93f54e4d2942a49323148f0e5`。

本次 0 Git API、0 host、0 Rust 执行、0 native、0模型/solver/DP；原源码 SHA 和逻辑均未改变。完整内容同时保存在工作区与 functions stores。
