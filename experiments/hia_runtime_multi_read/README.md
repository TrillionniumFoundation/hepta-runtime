# 多项文本转码的内存消息实测

核对 [hepta-runtime 27536d0 的历史资格样本](https://github.com/TrillionniumFoundation/hepta-runtime/tree/27536d056f1e61517b6e3a02358461c034c149f6/hia/qualification/multi_read_body/v1/codec_reserved_native_build)。这组样本保留了修正前后两份 HIA 原文。实测能重现其编码器保留字段的差异。这里没有推断当前服务使用了哪个版本。

## 兼容性结果

| 输入 | 649 当前样本 | 656 previous_body |
|---|---|---|
| 单项 ASCII、双项 UTF-8 与控制字符 | 两组严格成功，最终 JSON 全字节匹配 | 两组编码请求均被原编码器拒绝 |
| 一项或两项有名称、有记录、正文长度为零 | 两组严格成功 | 两组严格成功 |
| 内容超过样本上限、非法 UTF-8 | 两组诊断与清理次序匹配 | 两组诊断与清理次序匹配 |
| 对照时单独使用 649 同一输入的实测编码请求 | 提供原始请求 | 两组最终 JSON 与 649 对应结果逐字节一致，仅标 control |

649 和 656 的 f15 发出 HRCODEC1 模式 2 消息。字节 16 至 23 为小端保留字，649 填零，656 填正文长度。两份同源编码器 648 和 655 都要求这个字段为零，故旧样本的非空正文会得到 0xffffffff。编码器拒绝后测试以空结果正文表示依赖不可用，旧样本拒绝这一缺失结果。单独的配对对照只接受实测且除保留字外完全相同的消息，没有修改任何模块。

累计台账按有独立有效请求与确定输出的原文路径计数。649 和 656 都有完整的非空输入帧和非空 JSON 输出，487 个剩余路径降为 485。**656 的两个严格正例都使用空正文**。按非零正文直接通过原编码器的口径，本批仅 649 通过。650 独立跑完 31 个四步序列，按依赖排除。其余依赖也不重复记入累计数字。

## 测量范围

[固定夹具](samples.py) 模拟所有外部观察。名称、数字与 144 字节内容记录全在内存中，无文件或网络操作指向消息描述的对象。普通数值和文本片段由固定数据提供。实际执行的 HIA 消息转换包括父项拆分与状态清理 650、版本文本 652、UTF-8 检查 647 和 654、编码器 648 和 655、长度错误格式化 653。对照使用 Python 的 JSON、UTF-8、标准 SHA-256 与独立数字格式化。分段内容刻意拆在一个字节后，包括多字节字符内部。

每一轮 9 份原文各构建两次，比较 Core、flat 映像与原台账固定摘要。每一步把实测工作区交给下一次调用，输出区重新置零。中间消息和最终 JSON 的返回字均为 64，正文长度由帧中偏移 56 的字段确定，核对时包含整个正文和未写入的零区。两轮重放的 471172 字节事件台账一致。每轮 482 次 VM 与 Linux x86-64 原生回读比较共 362311688 字节，含 6 个严格末态正例、286 次中间交接、168 次依赖、20 个拒绝、2 个配对对照。

## 离线复验

使用 Python 3.12。LEDGER 是冻结的原始台账，D 是本目录。C、E、G、Q、V、X、Y、Z 分别指向 hia_runtime_business_examples、hia_runtime_text_entries、hia_runtime_array_entries、hia_runtime_batch_text、hia_runtime_data_forms、hia_runtime_vectors、hia_bellman_input、hia_runtime_memory_io。T 为私有临时目录，输出放在同级路径。

```text
python3.12 -IB "$D/review.py" --ledger "$LEDGER" --prior "$Z/remaining.jsonl" \
  --records "$D/events.jsonl" > "$T.summary.json"
cmp "$T.summary.json" "$D/summary.json"
python3.12 -IB "$D/test_messages.py" --ledger "$LEDGER" --prior "$Z/remaining.jsonl"
python3.12 -IB "$Q/receipt_ledger.py" --ledger "$LEDGER" --base "$C/remaining.jsonl" \
  --business "$C/events.jsonl" --text "$E/events.jsonl" --array "$G/events.jsonl" \
  --batch 488a155fba35f48d4858465a9248ba6573222f6e6b3dddbf5e480e2107973466 "$Q/events.jsonl" \
  --batch 073dffb368e26faefd010721e4e7338bf5e183df408d2ed29c59edee1ba74d09 "$V/events.jsonl" \
  --batch 028ac461790fda78dd66bed444884c0094a1405be6885e64ef6875709e17de61 "$X/events.jsonl" \
  --batch 34e5590ec6dc407895df7fe0aa8b1eb07d34665608f79d98f18aee1ae6e72409 "$Y/events.jsonl" \
  --batch 6697b890683c16c29dd29ffc1d24504a157795a44384cb1c389dfeea5ca18944 "$Z/events.jsonl" \
  --batch 3049413e53f3c2669725dc5c8aff9e3f560853210396e776b8718aa926b3e48f "$D/events.jsonl" > "$T.remaining.jsonl"
cmp "$T.remaining.jsonl" "$D/remaining.jsonl"
```

附加 --summary 可复算 inventory.json。重复追加本批或调换最后两批的顺序均得到相同剩余记录。[复核程序](review.py) 重建固定输入、完整预期输出并核对相邻阶段输入摘要。复核真实产物与完整工作区须执行重放。

## 完整重放

使用[前批运行说明](../hia_runtime_entry_batch/README.md)中的可信 Linux x86-64 环境、H、R、W、F、SEED、LEDGER。H 是 Hepta 91abfa71，R 是上述 Runtime 的原始路径集。F、B 分别为 hia_runtime_entries 和 hia_runtime_entry_batch。T 为支持执行的新私有空目录。

```text
python3.12 -IB "$D/compare.py" --root "$H" --runtime "$R" --ledger "$LEDGER" \
  --compiler "$SEED" --dispatch "$W/hia-linux-x86_64/hia" --scratch "$T" \
  --first "$F" --second "$B" --base "$C" --prior "$Z/remaining.jsonl" > "$T.events.jsonl"
cmp "$T.events.jsonl" "$D/events.jsonl"
```
