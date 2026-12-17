# 原 CI 工具的有限字节恢复

**已恢复两份精确原版工具；本项没有执行 CI 或模型。** 最终 pocket4 job `1a283136abd-774e-10b0` 为 succeeded/exit0，输出完整持久化。v3 结果 [RESULTS.json](v3/RESULTS.json) 为 8,780 B，SHA256 `e554229874d36904d5bc8872cd99fd06ac3242e977f282adbfa96f0d311a9b1d`。

| 工具 | 归档 SHA256 | 可执行文件 SHA256 |
|---|---|---|
| cargo-nextest 0.9.137 | d5a7d2e76a19b65006939e296eb19d776f820cfaa19514c01cf70a5185a885b8 | 43aae1265089c61ad9ba835713bad86e8e303be49b7523d3264ef65ce3cf2004 |
| ripgrep 15.1.0 | 1c9297be4a084eea7ecaedf93eb03d058d6faae29bbc57ecdaf5063921491599 | ebeaf56f8a25e102e9419933423738b3a2a613a444fd749d695e15eba53f71f2 |

除全归档与二进制 SHA 外，tar 成员顺序/类型/长度/mode 和原版本 stdout/stderr 逐字 SHA 也一致。仅解出已固定的单个 executable，不通用解包其他成员。隔离路径是 `/home/alex/wsp22-p1-original-tools-ef7f2d66edc9-v3/bin`；只修改版本子进程 PATH，不安装系统工具，不覆盖原工具。

## 完整失败与续传历史

- v1：同一官方 release URL 的原完整 GET 在 3,801,088 B 后连接重置；exit2，留下带 SHA 的原始截断前缀，未运行版本。
- 读取 ai395 原缓存时成功取回 1 MiB，后续 SSH255 连接断开；停止该读法。该完整重叠片段与 HTTP range 的 SHA 一致，未把局部片段冒充完整工具。
- v2：严格 206 范围续传；四个完整 1 MiB 范围，下一范围只收到 917,504 B 即超时。原件标明 incomplete，不写成完整 Range。
- v3：校验此前所有六个连续片段后，以剩余 464,832 B 闭合 nextest，随后以三个固定范围取回 rg。所有响应严格匹配 Content-Range 与所需长度；**累计 Range 请求 9/9，本轮 4/4**，没有重置重试计数、自动重试或换源。两个全归档通过原 SHA 后才提取并执行 --version。

完整请求、源码、失败/成功结果与终态分别保存在 [v1/](v1/)、[v2/](v2/)、[v3/](v3/)。原身份来源为 [TOOLS_RESULT.original.json](TOOLS_RESULT.original.json)。本目录不复制几十 MB 的官方工具二进制。

## 后续完整 CI 的资源单位纠正

重新读取原 `run_full_ci.py`（SHA256 `09a866af6eb4cf02c4c0ad5ae7f76c34083ba1083ec13b0c639f42c983e07a29`）确认，原 initial admission 的磁盘常量是 **30,064,771,072 B = 28 GiB**，内存是 12,884,901,888 B = 12 GiB。前次工作摘要误写“30 GiB”，现明确纠正；不更改原字节门，也不因摘要错误额外清理产物。新完整源码建立后必须再次用原字节门核验实时可用资源；工具恢复成功本身不代表这些后续 gate 通过。
