# 实际 checkpoint 的 HIA 批量权重生成桥

## 已完成的结果

唯一冻结任务已成功：4 份原 CURRENT 只读加载，60 次 buffer FFI 调用生成 12 份完整 decoder W/b 文件，共 3,194,880 个 FP64 词、25,559,040 字节。全部 12 份文件与原 Stage C、原标量 HIA bridge 的完整文件逐字相同。60 次源 allocation 全字节不变，60 次目标前后 canary 不变；原 CURRENT、原 C/scalar 文件和所有冻结来源前后保持一致。

实际 job `1a2c7e5a1d5-49c7-24fe1` 明确 exit 0，`output_complete=true`、`output_durable=true`。没有自动重试。公开终态为 `COMPLETED_TWELVE_BULK_NATIVE_ARTIFACTS`。

本任务闭合的是“已经通过公共资格的批量 HIA 内核，如何从实际 checkpoint 产生同一组候选权重文件”的接线。没有新增模型质量评价、forward、梯度或线上修改。质量结论继续对应已有 C/D 的相同候选，不将字节等价本身写成新增能力收益。

## 固定算法和实际调用

四个 arm 是 original_mean、original_ndu、context_mean、context_ndu；每个都保留 direct_B、projected_gradient_512、zero_endpoint 三种已冻结 k。k 的 binary64 原始位模式、hex、精确有理数比和 generation 均与 C/scalar 原记录一致。

每份文件布局为 `[4096,64]` 的 `speech.decoder.2.weight`，然后 `[4096]` 的 bias。固定词区间是 `[0,65536)`、`[65536,131072)`、`[131072,196608)`、`[196608,262144)`、`[262144,266240)`。因此每份恰为 5 次调用，总共 60 次；末块恰为 bias。

每块都从 CURRENT 的真实参数字节创建 source，destination 初始化为 poison 字节。实际结果只取自 native 调用后的 destination，再和两个原始参考块比较，写出到独立新文件。参考文件不会用作 target 初始化或实际输出来源。

结果字段 `native_scalar_calls=0` 只表示**没有额外标量 FFI 调用**。bulk 函数内部仍为 3,194,880 个词逐个调用已审的整数 RNE 标量缩放，并执行两遍验证/写入逻辑。没有宣称省掉标量算术。

## 工件身份

| 项目 | SHA-256 |
|---|---|
| 冻结协议 | `7f509f0b7865a8be73d840f0dfdd1def74edde311eddb6f7a7cefaec915f50f7` |
| 实际 bridge source | `dc3c37c82287a4da91adebc6618090d37f9ce866105b6c2cf804f6b0c72fed1f` |
| 新离线 sealed loader | `a998d10a9b66ac6eb266426e623869aa896cc311c18ce9712163e6e765145f59` |
| 未改变的 runtime mapping verifier | `e85114ea20081dc97ccca299e80a954c3c2165de63d22b776948a1c4001ff010` |
| 已资格 ELF | `e9cd0b073c57d8d5635479d394cc09d83c2836041d39ec7f32664aaf9643915b` |
| HIA Core | `d4b2a46f0c248fabb4cf4bff2906d05a716e578dc5a3acb61c94f5463b413cb8` |
| 本次实际结果（51,710 字节） | `1ef3cbdecdbc2e22bc5e666d105dd1223e437939e25d25342b68e93f64828165` |
| 本次 120 条调用事件（56,253 字节） | `e85d7bf17b811c4bd432dc2ae34fc7ea1dfb5e66e762154e92d3df68f324d677` |
| 原 bulk 公共资格结果 | `0b53da12b96c116328931451d305ca50f37f02a796d591534211c302be05af26` |
| 原 scalar bridge 结果 | `830efc7bb9fba93ba14fdbf382e9cc29639c4e0167ea1388bdcd194aac48abb3` |
| 原 Stage C 结果 | `99228ee260d9053a4627190ff0458946155fe0b302feec7f9469aa8d5fd817bf` |

原始结果为 `RESULT.original.json`，原始调用记录为 `PROGRESS.original.ndjson`。`COMPLETED_REVIEW.json` 保存独立只读复核结果，`OUTPUT_READBACK.private.json` 保存 12 份原生输出文件的独立 remote file_info 回执。

## 载入身份和清理

载入器将被 SHA 绑定的 ELF 写到自己拥有的 memfd，强制全部四个 required seals，并读回全部 ELF 字节。实际回执中 seals=15。原 runtime `verify_loaded_symbols` 随后核对实际函数入口地址属于该 sealed inode 的 `r-xp` mapping，记录文件大小 22,264 字节、buffer symbol 文件偏移 14,442。

descriptor 和 dlopen 引用在全部调用期间保持存活。任务先执行 dlclose，再关闭 descriptor；这两项实际完成且 `cleanup_completed=true`。若 dlclose 或 close 失败，异常会传播，结果不会声明清理完成。该验证是实际载入时的检查，序列化回执本身不作为执行权限或映射身份的替代品。

新 adapter 是明确的离线桥代码，使用原封不动的 mapping verifier；没有声称直接运行完整 Agent runner 模块。独立根审已阅读这两部分具体实现、完整 bridge 与冻结协议，审阅意见保存在 `ROOT_REVIEW_ZH.md`。

## 资源、时间和证据范围

实际使用原 ROG CPU Torch 2.9.1+cpu / Python 3.12.3，CPU 0，1 CPU quota、nice 15、2 GiB cap；没有 GPU 或 OOM。总 wall 2.4457851979823317 秒、CPU 1.8711976529999998 秒、峰值 cgroup memory 377,257,984 字节。60 次原生调用累计 wall 0.18586509890155867 秒、CPU 0.18581177700000007 秒。其余时间包括 checkpoint 只读载入、身份校验、文件比较与持久写入。

这些是本次固定任务的测量，不是交错、随机顺序、重复对照的性能实验。没有把该数字与其他主机或其他输入的公共资格相除，也没有给出受控加速比。

独立只读审查验证了全部 120 条 dispatch/return 事件的顺序、每块区间、60 次返回、三种候选的 k/generation、全部来源 SHA、原件 postcheck 和 12 个完整输出 file_info。每份文件均为 2,129,920 字节，完整 SHA 与 C/scalar 一致。没有为了复核重新下载 25.6 MB 私有参数，也没有本地重新计算每个块的 payload SHA；这两个边界在机器可读审查结果中保持 false。生成过程的逐块/全文件字节比较已经在冻结实际任务里执行。

本任务没有修改原 MCP 合同或 1024 词 patch 限额，没有用分片 patch API 规避限制。它是新的隔离离线完整参数文件生成任务，不是线上模型替换或部署。全输入机器码证明、compiler lowering refinement 和新的科学质量结论均不在本次完成范围内。

## 路径与保留策略

完整输出位于 ROG：

`/home/qian-qi/ndu-portfolio-ca8ebade3ce1-rust/continuation-20261229/execution/9b72-speech-hia-bulk-bridge-20261230-v1/output/private/`

文件名为 `<arm>.<method>.f64le`。所有 12 个完整文件继续保留，供后续按已有 SHA 直接消费。

当前有效本地证据目录为 `/tmp/hepta-wsp-9b72/bulk_bridge`。原 workspace 容量波动曾截断一个**尚未冻结**的新源码写入；未启动科学任务，也未触及已完成原件。截断副本及恢复片段均保留，完整代码经 AST 检查后迁移到此任务自有 `/tmp` 目录，逐文件 SHA 一致，再冻结。`LOCAL_MIGRATION.json` 记录了这一过程。旧 workspace 下的 bulk_bridge 目录保留为迁移前副本；后续发布应使用本目录。

13 份冻结文件在原子 create-only 暂存后，全部经过独立 SHA/长度回查，之后才派发唯一科学 job。已完成任务不应重放；后续应用这些结果直接读取保留的完整工件与上述身份记录。
