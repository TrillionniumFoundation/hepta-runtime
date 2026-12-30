# HIA 本地 MCP 离线安装包

此实验把 [hia_text_inventory_mcp](../hia_text_inventory_mcp/README.md) 的同一套 Rust 源码、工具定义与 13 个固定的 HIA 工具链文件打包为 Linux x86-64 本地 stdio 服务。无需在运行端安装 Rust、Python、LLVM 或编译依赖。安装器仅创建指定的新目录，向标准输出打印客户端配置片段，不修改现有配置。

## 使用已构建的包

在可信私有目录核实压缩包来源并执行以下命令。这里的摘要对应 [release.json](release.json) 记录的构建。换用其他构建时必须核实其独立摘要。

~~~sh
set -eu
umask 077
archive=hia-mcp-linux-x86_64.tar.xz
digest=2ad2492a29cf903abb079adde46493fd61773cce8216158394ada9e6ac8cf938
printf '%s  %s\n' "$digest" "$archive" | sha256sum --check -
tmp=$(mktemp -d)
tar -xJf "$archive" -C "$tmp"
bash "$tmp/hia-mcp-linux-x86_64/install.sh" "$HOME/hia-mcp"
"$HOME/hia-mcp/selftest.sh"
"$HOME/hia-mcp/config.sh" --toml
~~~

可替换安装目的地，父目录需已存在。Agent 配置可选 JSON 或 TOML，[使用说明](使用说明.md) 列出完整请求顺序、八种模式、分页和迁移方法。先调用 `hia_inventory_describe` 取示例，再调用 `hia_inventory_assemble`，必要时在同一会话调用 `hia_inventory_read`。安装目录一次由一个客户端独占。

- 运行依赖可执行的本地文件系统、glibc 2.39 或更新版本、libgcc_s、Bash、GNU coreutils、cmp 和 util-linux 的 prlimit、flock。解压用 GNU tar 和 xz。仅离线自检需要 jq 和 GNU basenc。
- 服务接收源码文本，返回供客户端核对的产物字节。它不接受客户端路径、不运行返回的程序、不连接设备，未注册为生产服务。
- 自检实际调用 stdio 服务，检验 v2 文本、基础 Core JSON 和 143,935 字节的旧版 Core，后者的 78,568 字节 ELF 分三页读取。测试只将还原的字节送入摘要计算。
- 固定文件哈希用于核对字节，无法替代可信分发、来源签名或语义证明。请使用经过审阅的源码和私有工作目录。进程限额无法保证进程树隔离。

## 从源码离线构建

在本目录执行命令。使用独立的可信工作目录。以下变量均指向已有目录。

- `RUNTIME` 是 hepta-runtime 源码根目录，Cargo.lock 摘要见 [release.json](release.json)。保留 [hia_x64_mcp](../hia_x64_mcp/README.md)、[hia_core_mcp](../hia_core_mcp/README.md) 和 [hia_text_inventory_mcp](../hia_text_inventory_mcp/README.md) 三个相邻实验目录。分开存放时向两个 Python 脚本传入 `--base`、`--core`、`--inventory`。
- `HEPTA` 是 [Hepta 13127fd](https://github.com/TrillionniumFoundation/Hepta/commit/13127fddfeb53bae9c595f2df8f5b1cc92237fd9) 的源码目录。按上述文本实验的说明准备新版 `BUILD/bin` 工具链，包含两个 CLI、九个 HIA 程序和两份清单。另有旧实验完整构建目录时，可以用 `--inventory-work "$INVENTORY_RUN"` 替换 `--bin "$BUILD/bin"`。
- `CARGO_HOME` 是已备好对应依赖和索引的可信离线缓存，例如此前在 Linux x86-64 对该 Runtime 执行 `cargo build --locked --bin hepta-runtime` 使用的缓存。当前脚本使用 `cargo build --frozen`，缺少缓存时停止。
- 构建使用 Rust 和 Cargo 1.95.0、Python 3.12 与 jsonschema、GNU patch、GNU tar、xz 及系统链接器。将实际工具链的 bin 加入 PATH，并保留 rustc sysroot 中的 `share/doc/rust/licenses`。本地记录使用 glibc 2.41、GNU tar 1.35、xz 5.8.1。

~~~sh
set -eu
umask 077
export CARGO_HOME
work=$(mktemp -d)
python3 -IB package.py --runtime-root "$RUNTIME" --hepta-root "$HEPTA" \
  --bin "$BUILD/bin" --work "$work/release" > "$work/release.json"
diff -u release.json "$work/release.json"
~~~

`$work/release/dist` 中包含可搬移目录、压缩包和校验文件。打包器从已固定的上游源码生成六份文件，逐一检验 SHA-256。单独的 Cargo 项目只选用 Runtime 锁定的依赖版本，启用 LTO 并去除符号。本机服务程序从原实验的 3,950,008 字节缩至 1,410,936 字节。

压缩时固定顺序、时间和属主。本机分别使用 `--bin` 和 `--inventory-work` 在两个独立目录从头构建，得到逐字节相同的服务程序及 741,580 字节压缩包。构建环境变化仍可能改变输出。若摘要不同，先检查差异，不要自动采用新值。

## 复验安装与搬移

清除 `HEPTA_HIA_*` 选择变量。以下命令使用与上面相同的工作目录和经核实的压缩包摘要。

~~~sh
archive="$work/release/dist/hia-mcp-linux-x86_64.tar.xz"
digest=2ad2492a29cf903abb079adde46493fd61773cce8216158394ada9e6ac8cf938
python3 -IB verify.py --archive "$archive" --sha256 "$digest" \
  --hepta-root "$HEPTA" --work "$work/smoke" > "$work/smoke.json"
~~~

脚本将压缩包复制到新目录再解压，核对安装前、安装后、搬移后及重启后的自检。路径包含中文、空格、双引号和反斜杠。客户端从无关工作目录以空 PATH 启动服务，检查 JSON 和 TOML 中的绝对路径，并验证拒绝重复安装、多余启动参数和第二个并发客户端。另一次真实 MCP 会话核对八种模式。

要复验输入边界和全部语料，按 [文本实验](../hia_text_inventory_mcp/README.md) 准备 `LEDGER`、`D`、`NOMINAL` 和 `BUILD/shared.hepta`。以下第一条测试只增加 `--ledger`，对应 [边界记录](controls.json)。第二条使用全部四项，执行完整语料重放。

~~~sh
python3 -IB verify.py --archive "$archive" --sha256 "$digest" \
  --hepta-root "$HEPTA" --work "$work/controls" --ledger "$LEDGER" \
  > "$work/controls.json"
diff -u controls.json "$work/controls.json"

python3 -IB verify.py --archive "$archive" --sha256 "$digest" \
  --hepta-root "$HEPTA" --work "$work/replay" --ledger "$LEDGER" \
  --products "$D/products.json" --nominal "$NOMINAL" --shared "$BUILD/shared.hepta" \
  > "$work/observed.json"
diff -u observed.json "$work/observed.json"
~~~

边界测试将一条 v1 文本补至 1 MiB，返回产物与原样本一致。另有 18 次协议错误和 8 次工具层拒绝，覆盖超限、页位置无效、旧产物失效、错误摘要以及未提供的工具。

[完整记录](observed.json) 覆盖 441 条 v1 路径和 61 条补充路径。五个复合类型用例使用先前独立降为基础 Core 的输入。另有一条自举源码，返回的 674,002 字节与固定发射器逐字节相同。重放按每项核对摘要和长度，仅保存小型收据。该结果限于这些输入与主机环境，不证明跨平台支持、产物执行安全或速度提升。
