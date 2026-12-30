# 单个静态 HIA 汇编器的本地 MCP

本实验沿用 [hia_text_inventory_mcp](../hia_text_inventory_mcp/README.md) 的 Rust rmcp 服务、三个工具名称、八种模式和分页协议。现在 `session/bin` 只有一个 2,641,920 字节的静态程序 `hia-all`。本机上，含协议服务在内的 `session` 文件总量从 4,558,008 字节降至 4,043,832 字节。每次汇编中，系统工具 prlimit 设置限制后在同一子进程启动它。请求只经管道传递，汇编阶段不调用 Bash，不使用临时文件。读取后续页直接访问进程内的最近一个产物。

## 离线安装

主机需为 Linux x86-64，安装到允许执行的可信私有目录。Rust 服务依赖 glibc 2.39 或更新版本及 libgcc_s。启动使用 Bash、GNU coreutils 和 util-linux 的 flock、prlimit。解压使用 GNU tar 和 xz。自检需要 jq 和 GNU basenc。运行无需 Python、Rust 工具链或联网服务。

取得可信来源的压缩包后，在其目录执行以下命令。摘要对应 [release.json](release.json) 中记录的 738,164 字节压缩包。

~~~sh
set -eu
umask 077
archive=hia-static-mcp-linux-x86_64.tar.xz
digest=03e36cd2a59675f6f512616153939830b2d725adc97ce45069cae21c66e2ed7e
printf '%s  %s\n' "$digest" "$archive" | sha256sum --check -
tmp=$(mktemp -d)
tar -xJf "$archive" -C "$tmp"
bash "$tmp/hia-static-mcp-linux-x86_64/install.sh" "$HOME/hia-static"
"$HOME/hia-static/selftest.sh"
"$HOME/hia-static/config.sh" --toml
~~~

目的地可换为任何可信的新目录，父目录需已存在。安装器不会覆盖已有目录或修改客户端配置。合并安装器输出的 JSON 或最后一条命令输出的 TOML 即可。配置里的命令是安装目录下 `hia-mcp` 的绝对路径，参数为空。每份安装只允许一个客户端。迁移时先关客户端，再保留权限搬移完整目录，最后重新获取配置。

## Agent 操作

1. 向 `hia_inventory_describe` 发送 `{}`，选择返回的一个完整示例。
2. 编辑 `source`，以字符串提交给 `hia_inventory_assemble`。明确指定模式。不要提交文件路径、命令或自加协议头。
3. 回复带有首页和完整产物摘要。若 `next_offset` 非空，在同一会话调用 `hia_inventory_read`，传入首个回复的 `generation`、`sha256`、`source_sha256` 以及以上一页 `next_offset` 为值的 `offset`。页长可选，范围为 1 至 32,768 字节。
4. 核实每页身份和偏移，按顺序解码 `bytes_hex`，最终核对 `total_bytes` 和 SHA-256。进入汇编处理就会清除上一份产物，失败后也不能取回上一份。可沿用 [receive.py](../hia_text_inventory_mcp/receive.py) 收取新对象。

| 客户端模式 | 服务构造的前缀 | 输出 |
|---|---|---|
| flat | 无 | 三缓冲区裸机器码 |
| bounded-flat | HBR1 | 采用栈预算约定的裸机器码 |
| exec-wide | 无 | 可执行 ELF |
| elf | 无 | 显式导出的可重定位 ELF |
| exports | HBE1 和导出帧 | 可重定位 ELF |
| v6-elf | HBV1 | 受限双 i32 入口的可重定位 ELF |
| core-elf | HBJ1 | 基础 Core JSON 自带导出的可重定位 ELF |
| core-exports | HBJ1、HBE1 和导出帧 | 基础 Core JSON 使用外部导出的可重定位 ELF |

两个外部导出模式需要 `exports` 和 `max_bytes_per_buffer`，服务写入小端 u32 上界和以换行结尾的导出行。该上界不能证明调用者实际持有有效内存。基础 Core 仍经过版本转换前后两次验收。复合类型须先在其他阶段降为基础 Core。

## 身份、限制与实测边界

- 服务启动和请求汇编或发现工具时核验静态程序的摘要、大小及文件权限。返回的 `entrypoint` 为 `hia-all`。`entrypoint_sha256`、`emitter_sha256` 和发现结果的 `core_cli_sha256` 指向同一个静态程序。旧的独立验收器和版本程序已合并，发现结果不再提供它们的独立文件摘要。`toolchain_sha256` 指向 [files.sha256](files.sha256)，源码摘要不含服务添加的协议头。
- 协议单行最多 8 MiB，HIA 文本连同帧头最多 1 MiB，基础 Core 原文最多 262,144 字节，最多保留 1 MiB 产物。每次子进程最多 128 MiB 地址空间、6 秒 CPU 时间、64 个文件描述符，禁写普通文件和 core dump。文本和 Core 的等待上限分别为 45 和 120 秒。
- [limits.json](limits.json) 对 14 种输入逐一验证边界。恰好达到输入上限时，五条填充至边界的 v1 示例和两个基础 Core 示例输出匹配。六条填充至边界的 v2 示例及一条 v1 的 v6-elf 示例收到原生阶段容量拒绝，无产物。所有 14 条多一个字节的请求均收到协议参数错误。传输上限不保证每种源码都能在原生阶段完成。
- [quick.json](quick.json) 记录解压、安装、中文和特殊字符路径搬移、空 PATH 启动、重新启动、八个示例及 61 条补充路径。包括 143,935 字节的旧版 Core、五个已在外部降为基础 Core 的输入和另测的 499,095 字节自举源码。自举结果为 674,002 字节，分 21 页核验。
- [full.json](full.json) 记录搬移后同一个 MCP 服务进程中的 5,064 次请求和 955 次成功汇编。语料部分含 502 条路径及其中 441 条的替代 v2 写法，合计 943 次汇编、4,977 页、146,387,702 字节。所有长度和 SHA-256 均匹配。另 12 次成功汇编来自示例、边界、重复读取测试和独立自举输入。
- 只验证本地生成、传输和样本结果。服务不执行产物、不接入设备、不注册生产权限。哈希匹配不证明语义安全或最优性能，进程限额也无法替代系统隔离。仅使用可信工具和经过审阅的输入。

## 从源码复现

从本目录运行，保留 [离线安装实验](../hia_mcp_install/README.md) 及其三个前置 MCP 实验为相邻目录。若分开存放，构建可用 `--install`、`--inventory`、`--core`、`--base` 指定位置，复验使用后三项。

- `RUNTIME` 是 hepta-runtime 根目录。`HEPTA` 是 [Hepta 13127fd](https://github.com/TrillionniumFoundation/Hepta/commit/13127fddfeb53bae9c595f2df8f5b1cc92237fd9) 的语料根目录。`TOOL` 指向新版 Hepta 的 `experiments/hia_all_pipeline` 构建生成的 `g3/hia-all`，摘要见 [files.sha256](files.sha256)。
- 使用 Rust 和 Cargo 1.95.0、Python 3.12 与 jsonschema、GNU patch、GNU tar、xz 及系统链接器。保留 rustc sysroot 的 `share/doc/rust/licenses`。将实际工具链 bin 加入 PATH，设置 `CARGO_HOME` 为已有依赖的可信离线缓存。构建使用 Cargo 冻结模式。清除 `HEPTA_HIA_*` 选择变量。
- 依照 [文本实验](../hia_text_inventory_mcp/README.md) 准备 441 行的 `LEDGER`、含 61 个产品的 `PRODUCTS` 文件、已降为基础 Core 的 `NOMINAL` 目录和 `SHARED` 自举源码。工作目录需在输入树之外。

~~~sh
set -eu
umask 077
export CARGO_HOME
work=$(mktemp -d)
python3 -IB build.py --runtime-root "$RUNTIME" --hepta-root "$HEPTA" \
  --tool "$TOOL" --work "$work/release" > "$work/release.json"
diff -u release.json "$work/release.json"
archive="$work/release/dist/hia-static-mcp-linux-x86_64.tar.xz"
digest=03e36cd2a59675f6f512616153939830b2d725adc97ce45069cae21c66e2ed7e
for run in quick limits full; do
  python3 -IB verify.py --archive "$archive" --sha256 "$digest" --run "$run" \
    --hepta-root "$HEPTA" --ledger "$LEDGER" --products "$PRODUCTS" \
    --nominal "$NOMINAL" --shared "$SHARED" --work "$work/$run" > "$work/$run.json"
  diff -u "$run.json" "$work/$run.json"
done
~~~

零上下文补丁只在新建目录应用。源输入和生成结果各自按清单核对。更换链接器、系统库或压缩程序可能改变产物。若摘要不同，应先检查差异。完整模式还会重放 441 条 v1 及其逐一核实过源码摘要的 441 条 v2 写法。也可分别以 `--run v1` 和 `--run v2` 复验。
