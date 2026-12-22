# 冻结与写入计量

`NATIVE_PROTOCOL_DRAFT.json` 及远端 `native_review_draft_v1` 永久保留原字。批准后的 `NATIVE_PROTOCOL_FROZEN.json` 与唯一 H 请求另存，不把草案改写成已执行结果。

此次输出预算分为两个明确口径：

1. `native_once` 内由 IO 写入的工件，以及固定编译器在其中生成的临时 object/ELF/发布路径，纳入原 16 MiB 写前总帽。链接时预占三逻辑文件 12 MiB；正常返回且临时目录关闭后转换为实际 ELF 字节。终末文件自身计入 `io.written`。
2. 根目录 `NATIVE_CLAIM.json` 是一次性 O_EXCL 标识，另列实际 bytes 和 SHA。其写入在新工件目录初始化前进行，文件已 fsync，随后 IO 对根目录 fsync。它不在 `io.written` 中，不声称整个工作目录只有 16 MiB 写入。源码、冻结协议和静态运输回执同样属于事先准备资料，不能混入新原生科学成本。

完成后以原 H durable exit 0、完整无截断 stdout/stderr、最终预算门以及全工件读取验证作为成功条件。报告将同时保留准备事件成本、当前编译/原生成本与资料运输成本；任何已有 UNKNOWN 身份继续独立保留。
