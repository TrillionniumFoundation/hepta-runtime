# 已有完整研究源树只读归档

状态：NOT_RUN。此包只封装 AI395 已保留的 v4 源树，供后续 Mac 使用已有 ai395-lan SSH 路由复制原字节；不再下载已经失败的 codeload 前缀，不依赖已丢失的 target/debug/deps。

根节点已实际确认原 SOURCE_SNAPSHOT 与六个源锚。此请求进一步逐一读取全部 11,041 个文件，共 250,185,604 字节，核对原快照每项 SHA，再写仅本任务所有的新 ZIP。ZIP 包含这些原件及原快照，共 11,042 项；完整解压读回 CRC/SHA 后再次核对原文件元数据和全 ZIP SHA。原目录不写入、不改时间戳，不执行任何仓库代码。

输入是已执行过 27 项测试、但尚有两项 Clippy lint 的旧源。归档不会把它改成最终源；Mac 后续只会施加已审两处 lint 改动，且最终全源必须等于 a4f56fe07c8cee3cbed2348eb7e5684648b7e330fbd6ce6e05198f98e6ff79d6。这个关系明确保留历史失败和原 source lineage，不声称旧 target 或测试 ELF 仍然存在。

直接使用 UNEXECUTED_H_REQUEST.json；新 root 是 create-only owner claim。开始或结果未知时仅观察同 key/root，不再启动替代任务。成功需要原 H 权威终态、完整 RESULTS/COMPLETE 及全 archive 身份；随后才机械绑定 Mac 传输请求。当前只有本地 AST 检查，0 远端、0 Rust、0 测试、0 native、0 模型。

固定研究 base 6ca0a2a6dd7404901e49e725b57209ddfa1a4964 与当前默认 f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9 分叉。归档和后续四调用不是默认分支已完成集成的证明。资源限额是准入与失败边界，不保证最大合法输入一定在预算内成功。
