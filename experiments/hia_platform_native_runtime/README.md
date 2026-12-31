# Linux ARM64 五代跨仓回放

[原生五代回放](../hia_platform_native_wide)从同一组 11 个 HIA 模块的原文连续重建汇编器。这里沿用执行器、逐件读回和日志核对，加入 Runtime 清单、前缀组合器与独立对照。只执行核过完整 SHA-256 的汇编器与组合器，任何应用、变体和可重定位对象均只作为数据。

## 复验方法

在 hepta-runtime 根目录使用 Node 22。H、R、X 分别指向下列只读检出。

- [Hepta bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa) 提供汇编器、[原文与目标清单](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_arm64_runtime_targets)及组合器。
- [Runtime 27536d0](https://github.com/TrillionniumFoundation/hepta-runtime/tree/27536d056f1e61517b6e3a02358461c034c149f6) 提供基础 791 份原文。
- [Runtime 90e012f](https://github.com/TrillionniumFoundation/hepta-runtime/tree/90e012f607a221377272775aa09043f23e76525b) 提供新增 5 份原文。本检出的 5 份原文摘要相同时可用 X="$PWD"。

~~~bash
set -euo pipefail
umask 077
D=experiments/hia_platform_native_runtime
W=$(mktemp -d)
mode=full
node "$D/run.mjs" "$H" "$R" "$X" --controls pilot | cmp - "$D/controls.json"
node "$D/run.mjs" "$H" "$R" "$X" --plan "$mode" | cmp - "$D/$mode-expected.json"
node experiments/hia_portable_platform/run.mjs "$H" image >"$W/g0"
TMPDIR="$W" node "$D/run.mjs" "$H" "$R" "$X" "$W/g0" "$mode" "$W/log.json.gz" >"$W/actual.json"
cmp "$W/actual.json" "$D/$mode-expected.json"
node "$D/run.mjs" "$H" "$R" "$X" --verify "$mode" "$W/log.json.gz" | cmp - "$W/actual.json"
sha256sum "$W/g0" "$W/actual.json" "$W/log.json.gz"
~~~

原生步骤需要 Linux ARM64、/usr/bin/prlimit 和无其他写者且允许执行的私有目录。已由相同平台引导重建的 g0 可复用。从 g0 到 g4 四次重建和每次请求前都核对镜像。各次子进程 CPU 20 秒、墙钟 12 秒、地址空间 2 GiB、栈 8 MiB，常规文件写出和 core dump 上限为零。应用请求含目标行上限 1 MiB，自编流另限 4 MiB。信任 Node、系统、账户、参考清单、代码检出和私有目录。

## 预期工作量

[full](full-expected.json) 与 [pilot](pilot-expected.json) 由清单推导。--plan 重读原件核对摘要与请求长度。--controls 用 V8 由 HIA 原文重建组合器及对应五份对象，核对符号表并解释运行两组组合与十个变体。两者均可单独运行。真实原生运行保存 gzip 压缩的逐项收据，并打印约 2 KiB 的汇总。--verify 重读原文和日志复核。日志无签名，要独立验出原始对象请重跑原生命令。

| 跨代检查 | pilot | full |
|---|---:|---:|
| 每代 Hepta 路径 | 115 | 570 |
| 每代 Runtime 完整路径 | 14 | 794 |
| 两库不同原文 | 125 | 1,145 |
| 五代各五目标的两库对象 | 3,225 | 34,100 |
| 加 11 个模块与 1 个组合器后对象 | 3,525 | 34,400 |
| 上述对象中与 g0 逐字节比较 | 2,820 | 27,520 |
| 含额外复验的对象总数 | 3,630 | 34,505 |
| 原生子进程总数 | 3,719 | 34,594 |

pilot 用旧 wide 集合、组合涉及的 9 份完整原文及 5 份补充。full 对完整路径逐条运行，重复内容保留。每代 6,820 个两库对象中有 5,645 份不同字节。62 条路径含公开符号，共 91 个。五个系统各自核对预定的对象长度、摘要和符号表。每代另核对 11 个 Linux 模块正文与该代运行镜像的实际字节。这里没有实际链接应用或验证各系统加载、调用和运行结果。

## 两份前缀

从零计数的 237 和 241 缺失被调函数，按[组合规则](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_arm64_runtime_owned)处理。仍依赖 238 与 242 内的辅助函数定义。只将这些定义、前缀及所列组件交给组合器，完整原文保留作逐字节参照。[另一份重编号逻辑](compose.mjs)也须得到相同文本。

| 前缀 | 辅助函数数与字节数 | 后续组件 | 完整原件与字节数 |
|---|---|---|---|
| 237 | 20 个，39,362 字节 | 234、233、235、236、232 | 238，410,010 字节 |
| 241 | 9 个，16,873 字节 | 240、239 | 242，387,855 字节 |

[组合器重建](bootstrap.mjs)用原始 HIA 区域汇编器的较早版本，生成与历史收据一致的 65,536 字节镜像。[同源新版](joiner.json)的可执行容器摘要有差异，两者的 50,208 字节正文相同。实际执行固定历史版本，五代发出的 Linux 对象正文必须分别与其匹配。这里运行同一组合器五轮。

[额外核对](join_audit.mjs)共 175 次进程调用，包含 5 次 Linux 组合器发码、10 次完整组合、50 次独立前缀拒绝、50 对完整原件与组合件的五目标发码。另在首轮每组追加一个组件验证编号变化，并检查仅首组、组件首函数号错误、缺末尾 LF 和无效被调函数引用。8 个无效组合都要求退出 75 且标准输出为空。两份恢复件与原清单重复，计入复验次数，完整路径数保持 794。日志程序另用 10 份单项变更的副本检查拒绝路径。
