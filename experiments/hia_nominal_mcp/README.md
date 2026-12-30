# Agent 直接提交原始复合 JSON

这个离线实验让 Agent 在 Linux x86-64 上用同一份原文取得规范 Core 和可重定位 ELF。应用层仍使用 [原静态实验](../hia_static_mcp/README.md) 的三个 MCP 工具及八个旧模式，新增两个模式。无需先在 Python 中展开记录、枚举或任务。

| 参数 `mode` | 服务添加的前缀 | 输入 | 成功时的 `format` |
| --- | --- | --- | --- |
| `nominal-core` | HBC0 | 原始复合 JSON 字符串 | `hia-core-json`，通过首次准入的规范 Core |
| `nominal-elf` | HBC1 | 同一份原文 | `elf64-relocatable`，经过版本适配和再次准入后发码 |
| `core-elf` | HBJ1 | 自带导出的基础 Core JSON | `elf64-relocatable`，可与 HBC1 做字节对照 |

HIA 前端支持记录、持有所有者的泛型枚举和协作任务的有限子集。HIA 内部先尝试记录与枚举内核，只有该内核明确返回 INVALID 才进入任务内核。服务不会改用宿主实现。十个模式都调用同一份 [固定的 hia-complete](files.sha256)。HIA 负责语法处理、展开、验收、版本适配和机器码生成。Rust rmcp 负责本地 stdio、协议封装、输出格式检查和暂存最近一个结果。Bash 负责安装、启动与自检。可选 Python 客户端只负责选择、诊断和核对传输结果。

## 安装

需要 Linux x86-64、4 KiB 页、glibc 2.39 或更新版本、libgcc_s、Bash、GNU coreutils、util-linux 的 flock 与 prlimit。解包需要 GNU tar、xz，自检另需 jq 与 basenc。运行 MCP 服务不需要 Python、Rust 工具链或联网。选用可信且允许执行程序的私有目录，取得与 [release.json](release.json) 对应的压缩包并独立确认其来源。

~~~sh
set -eu
umask 077
archive=hia-nominal-mcp-linux-x86_64.tar.xz
pin=8ddaa01a2dbfc21ce3574a04333be1d5d719d4efa092edae4909bee8562a2516
printf '%s  %s\n' "$pin" "$archive" | sha256sum --check -
work=$(mktemp -d)
tar -xJf "$archive" -C "$work"
P="$HOME/hia-nominal"
bash "$work/hia-nominal-mcp-linux-x86_64/install.sh" "$P"
"$P/selftest.sh"
"$P/config.sh" --toml
~~~

安装器拒绝覆盖已有目录。把输出的 JSON 或 TOML 配置合入客户端即可。每份安装同时只接一个客户端。关闭连接后可保留权限搬移整个目录，再从新位置生成配置。旧版 SDK 固定了旧程序和旧服务摘要。切换本包时请同时使用本包的 `guide/`。构建时写入新服务的实际 SHA-256，SDK 核对服务、启动脚本和静态 HIA 文件，启动脚本核对整个文件清单。外部独立核对压缩包摘要仍然必要。

## 调用

1. 完成 MCP 初始化，调用 `tools/list`，再调用 `hia_inventory_describe`，参数为 `{}`。从返回的十个完整示例中选择模式。旧模式为 flat、bounded-flat、elf、exports、exec-wide、v6-elf、core-elf、core-exports。
2. 调用 `hia_inventory_assemble`，传入 `mode` 和完整原文字符串 `source`。两个新增模式都使用文档内的导出，不接受外部 ABI 参数。不要添加协议头。工具不接受文件路径、命令或部署目标。
3. 按偏移解码 `bytes_hex`。若 `next_offset` 非空，在同一连接调用 `hia_inventory_read`，传入首个响应的 `generation`、`source_sha256`、`sha256` 和新 `offset`。核对每页身份、偏移和最终字节数及摘要。只有规范 Core 需要按 UTF-8 解码。Core 回复中的 target 表示工具目标环境。
4. 收齐并自行保存可信结果后才能发下一次汇编请求。进入汇编处理会清除前一结果，失败同样会清除。拒绝保留诊断，不返回产物。没有可靠证据时 SDK 不报告代码位置。新候选不会被自动采纳。

可选的 Python 3.11+ 标准库客户端示例。最后一条命令返回完整字节的十六进制表示，去掉 `--hex` 可只看元数据。

~~~sh
python3 -IB "$P/guide/run.py" discover --install "$P"
printf '%s\n' '{"input":"nominal-json","product":"primitive-core","abi":"embedded","targets":["x86_64-unknown-linux-gnu"]}' |
  python3 -IB "$P/guide/run.py" select --install "$P"
jq -cn --rawfile source "$P/examples/composite_v2.json" '{mode:"nominal-core",source:$source}' |
  python3 -IB "$P/guide/run.py" assemble --install "$P" --hex
~~~

## 实测范围

- [原文重放](original.json)在一个实际安装的服务进程上按固定清单提交 502 个文件，包括 5 个原始复合 JSON、51 个基础 JSON 和 446 个文本文件。[另一进程](paired.json)只提交 441 个文本文件对应的 v2 写法。两批均先核对输入摘要，后核对返回的全部 4,977 页、146,387,702 字节与每份历史产物的长度、SHA-256。没有读取预展开的复合输入。
- [安装和差分验证](verified.json)解压后安装、迁至带中文与空格的目录并重新启动。使用 Hepta 的 Python MCP 客户端和随包 SDK 完成 997 次 RPC，核对实际工具定义、十个模式的选择与输出、任意位置读页、失效游标、拒绝后修正、参数限制和未知工具。旧八个示例逐个与原实验记录比对。
- 同一验证用 138 个名义类型输入分别请求 HBC0 和 HBC1。Core 与独立宿主验证器逐字节比较。将真实返回的 Core 送入 HBJ1 后，产物与 HBC1 逐字节比较。还对照同一 HIA 程序的原生参考记录。包括正好 131,072 字节的输入。125 个可用 UTF-8 表示的非法输入在两种模式共被拒绝 250 次。另有两份无法表示为 JSON 字符串的无效 UTF-8 字节序列，直接对随包 HIA CLI 做双入口拒绝检查，不计入 RPC。合法但超范围的七字段记录、含 25 个函数的程序及超长输入也验证拒绝。
- [传输边界](limits.json)重放旧接口 14 组边界，再加入两个新模式。16 个输入各多一个字节均返回参数错误。达到上限时，5 个 v1 例、2 个基础 Core 和 2 个名义类型例成功，另 7 个输入收到原生容量拒绝，没有产物。
- [可选 SDK 检查](client.json)关闭 Python site 包后逐次启动命令行。检查目标不明确时保留选择、遇到 JSON 错误后修正、收齐跨页的 33,381 字节任务 Core、重新发码并与原文入口的 15,936 字节对象比较。

每个请求只发给本机固定程序。普通文本加帧上限 1 MiB，基础 Core 上限 262,144 字节，复合原文上限 131,072 字节，均按 UTF-8 字节数检查。返回值最多 1 MiB，每页最多 32,768 字节。传输上限不保证所有原生阶段接受。子进程地址空间 128 MiB，CPU 时间 6 秒，文件描述符 64 个，普通文件大小和 core dump 限额为零。进程限额不能替代系统隔离。产物没有执行、链接或部署，ELF 仍可能需要分配器等外部依赖。验证仅覆盖固定样本及其对照，不能推出全部语言特性、任意机器码的安全、性能或设备兼容性。

## 从源码复验

从本目录执行。使用 Rust 与 Cargo 1.95.0 的实际工具链、Python 3.12 和 jsonschema、GNU patch 以及上述系统工具。设置 `CARGO_HOME` 为可信离线缓存，保留 rustc sysroot 内的许可文本，清除 `HEPTA_HIA_*` 选择变量。

- `RUNTIME` 是带冻结 Cargo.lock 的 hepta-runtime 根目录。保持 [hia_static_mcp](../hia_static_mcp)、[hia_agent_guide](../hia_agent_guide) 及旧版 MCP 实验目录相邻。分开存放时可用 `assemble.py` 的 `--static --guide --install --inventory --base --core` 指定，重放可用 `--inventory` 或 `--static`。
- `HEPTA` 是 [Hepta 13127fd](https://github.com/TrillionniumFoundation/Hepta/tree/13127fddfeb53bae9c595f2df8f5b1cc92237fd9) 的独立检出。另用 `EXP` 指向带有 hia_complete_nominal、hia_x64_additional 等目录的新版 Hepta experiments。按 hia_complete_nominal 的说明生成 `TOOL`，即 g3/hia-complete。按[文本实验](../hia_text_inventory_mcp/README.md)生成 441 行的 `LEDGER` 文件 native-pairs.jsonl。这里不需要额外的已降级 Core 目录。
- 输出使用独立空目录。构建材料固定旧版派生源码、SDK 输入、静态 HIA 程序、Rust 依赖与最终工具定义。下例核实生成的包与记录完全一致后才运行。

~~~sh
set -eu
umask 077
export CARGO_HOME
W=$(mktemp -d)
products="$EXP/hia_x64_additional/products.json"
python3 -IB assemble.py --runtime-root "$RUNTIME" --hepta-root "$HEPTA" \
  --tool "$TOOL" --work "$W/build" > "$W/release.json"
cmp release.json "$W/release.json"
archive="$W/build/dist/hia-nominal-mcp-linux-x86_64.tar.xz"
python3 -IB verify.py --archive "$archive" --sha256 "$(jq -r .archive_sha256 release.json)" \
  --hepta-root "$HEPTA" --products "$products" --work "$W/test" \
  --records "$EXP/hia_composite_native" --enums "$EXP/hia_enum_native" \
  --chains "$EXP/hia_chain_native" --complete "$EXP/hia_complete_nominal" > "$W/verified.json"
cmp verified.json "$W/verified.json"
P="$W/test/新 位置"
pin=$(jq -r .file_manifest_sha256 release.json)
python3 -IBS client_check.py --install "$P" --manifest-sha256 "$pin" > "$W/client.json"
cmp client.json "$W/client.json"
python3 -IB limits.py --install "$P" --manifest-sha256 "$pin" --hepta-root "$HEPTA" \
  --ledger "$LEDGER" > "$W/limits.json"
cmp limits.json "$W/limits.json"
for suite in original paired; do
  python3 -IB inventory.py --install "$P" --manifest-sha256 "$pin" --hepta-root "$HEPTA" \
    --suite "$suite" --products "$products" --ledger "$LEDGER" > "$W/$suite.json"
  cmp "$suite.json" "$W/$suite.json"
done
~~~
