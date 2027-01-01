# 587 v3 完成原件：单次只读保全协议

本任务只复制已完成的 source、metadata、run 和原闭库/产物副本。Root 的真实科学 job 为 `1a2d2a52e84-5600-1a45`；其 RESULT、外层终态和完整原证据清单分别固定为 a24c70f7…e3698、13eb79b5…24ff2、812adea5…0b15a7。没有重新执行 stage、norm、恢复或原 SDK 的入口。

## 输入与完整性

三棵固定根为 `wsp-target-word-owner587-bd719729-v3`、同名 `.metadata_once`、同名 `.DIRECT_RIDGE_once`。原 source 65 件、58 项冻结原字保持；六份后来加入的 source review、实际请求/许可/物化回执和 Root 工具对象单列，总 source 71 件。metadata 11 件。run 原清单 2546 件、35,441,420 B；清单自身与终态另两件，合计 2548 件、36,484,179 B。原 provider 对象文档 18,305 B / 0b400be161be0e5af5efc5ee790ed27c7fae575ce75161e4c9df98339fdcba99，位于 source 根，明确是科学完成后的文档，不加入原58/65成功声明。

另保全已绑定的11份继承 metadata/原 ld 文件，不遍历当前可变 service。原 current SQL 的前态来自 metadata 保存副本，后态来自科学 run 的 CLOSED_THREE_STORE_CUSTODY 副本；不打开原 live SQLite，不创建 SQLite journal。预计合计2641原件、43,371,683 B。实际脚本必须逐件算SHA、核全部清单和三个根的精确文件集合，不能只信预计数。

仅排除 `.hepta-lock-` 后24位十六进制且大小严格为0的工具锁文件，并把其精确路径、stat身份记入索引。任何其他未知文件、symlink、special file、manifest差异均失败。source原目录允许的后来文档由六个实际descriptor明确固定。

## 一次执行与资源

Root 持有唯一派发权；本包未派发、未导入SDK、未执行Python AST或科学函数。完整 `H_PROCESS_REQUEST.json` 与 `STDIN_PAYLOAD.json` 为待Root核对后一次执行的原字。固定原 metadata 的复制式venv Python，`-I -S -B -c`；不切解释器、不安装依赖。请求key为 `wsp-bd719729-owner587-v3-complete-custody-v1`。

整个成功预算从脚本第一行 monotonic 起55秒，CPU45/46秒，AS512MiB；provider60秒、1CPU、512MiB、nice15。单原件64MiB、全部原件96MiB、最多6000件，ZIP128MiB，累计读取512MiB。原件实际约41.4MiB，含复制与ZIP校验的数次顺序读仍受总读取门。无子进程、网络或目标模块导入；不将Python/压缩库内部初始化称为全面零熵，只声明显式RNG调用0。

所有预检先于新输出根创建。脚本仅写新 `wsp-target-word-owner587-v3-custody-bd719729-v1`，create-only 0600/0700，原路径写入拒绝。保存脚本和Root配置原字、完整索引、单个完整私有ZIP、结果；失败保存失败记录及部分原件，不自动重试、清理、retire或覆盖。

## ZIP及证据边界

每个原文件两次读取的hash/stat必须相同；ZIP完成后再逐member SHA及CRC核对，最后重查原件stat与三个根集合。每个member标为普通文件，独立ZIP包含2641原件加3个custody源/配置/索引文件，预计2644项。运行结果仍须与真实provider exit0合并才称保全成功；源码没有把终态文件本身当作provider终态。

原ROOT_TOOL文档保存的是原工具对象JSON序列化，不是网络原始字节。custodian只固定其原字，不伪造缺失science start，也不重新查询或重演原job。所有capability URI、SQL、journal、artifact均只进入私有ZIP。公开报告须另作显式字段投影，不能把投影称原件。

本次保全不是后续独立数值审查。5次参数、582次范数、591104字对、4fresh lease释放与owner epoch+2/完整恢复将另在保存数据上审查；不在custody脚本里重新读取张量为数值或导入原reference/SDK。原两次587失败和UNKNOWN边界保持原记录。
