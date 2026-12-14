# Runtime source-map 增量合入与默认路径修复

本提交将固定主线 `6510eaebb3041b0af5de66c943a034db5a673517` 的 source-map 开发组件合入已审候选 `651f54709effad27d6784cce337dde59fa38cc4e`。共同祖先 `199cd498309fceed40f11e4ea2844e5e32463a8a` 上不存在双方修改同一路径的冲突。315 个主线差异路径全部位于 `hia/authoring/source_map_v1/`，原候选的 MCP、Worker、终态消费代码及 14 个先前证据文件完整保留。

纯合并提交为 `36e65bf8ac9d0f5781f9f4d7b9988ae8d0b52c8d`，独立重算全树 `6767c04d1cd7dfdd3f646ee069982f271a5fc786`：9,493 文件，385,229,032 字节。完整回读了 110 个源码/说明路径、103 个唯一 blob，共 2,520,945 字节；78 个 Python 或作者伪代码文件语法解析通过。这些检查证明精确合入和明确的源码检查范围，不等于所有新增程序的语义证明。

审查中发现 `strict-vm-ledger/reports/replay_reports.py` 的两个默认路径少向上一级，落到不存在的 `strict-vm-ledger/report*`。后继只修改这两个默认表达式，使其指向仓库实际 `source_map_v1/report` 与 `report_indexed`；显式参数保留。通过真实 argparse 分别核对默认和显式覆盖，并将其余完整脚本字节逆变换为原件；同步更新说明及对应清单。参数解析之后即停止，未运行 VM、机器码、编译器或 Rust。

原 169 个 regular、205 个 indexed 完整 VM 比较与 indexed `query-256` 的一个预算停止仍归属于原主线记录。没有提高原 10,000,000 步限制，没有把停止算作完成，也没有把旧原生执行归入本次。完整 Runtime 资格、公共路径注册、生产安装和旧栈删除资格均保持未完成。

完整逐项资料见 `ROOT_REVIEW.json`。原运行记录和原失败全部保留在父提交及随合并带入的证据路径中。
