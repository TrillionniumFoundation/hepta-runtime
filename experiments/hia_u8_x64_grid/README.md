# 在 Apple M5 上由 HIA 全域生成 x86-64 叶函数

[同一份 HIA 原文](../hia_u8_x64_leaf/leaf.hepta) 在 M5 上为 System V AMD64 和 Windows x64 两种 ABI 生成了 **131,584 个完整对象**。独立模型重新读取完整记录流，逐项核对容器、机器指令、系数、偏移与结果。V8 解释同一原文，33 个分组及全流摘要与 M5 原生生成结果相同。全过程没有运行 x86-64 生成物。

## 结果和范围

每个 ABI 覆盖所有 256 × 256 个字节仿射计划与 256 个平方加偏移计划。分别对应 (mx+b) mod 256 和 (x²+b) mod 256。覆盖全部有符号立即数和位移的边界，包括 127、128、255。输出由 [HIA 发射器](../hia_u8_x64_leaf/) 编码，无外部 x86-64 汇编器。

|指标|Linux x86-64 ELF|Windows x64 COFF|
|---|---:|---:|
|对象|65,792|65,792|
|独立字节输入与计划组合|16,842,752|16,842,752|
|参考对象逐字节匹配|26|26|
|常量返回，含零|256|256|
|恒等零扩展|1|1|
|LEA|1,023|1,023|
|IMUL 立即数|64,256|64,256|
|平方|256|256|

[grid.json](grid.json) 按目标列出正文和对象长度、操作计数及摘要。审查器为每个对象复核 256 个低字节输入，并分别以实参高位全零和全一执行解码模型。共 33,685,504 组输入，67,371,008 次模型求值。另用有限差分重建结果表，仿射计划的一阶差分为 m，平方计划的一阶差分从 1 开始且每步增加 2。两种 ABI 的表逐字节相等。有限域枚举不覆盖任意 x86 程序或完整处理器行为。

[host.json](host.json) 绑定 M5、Darwin 25.6.0、Apple clang 21.0.0 与本机工具。只执行固定 AArch64 发射器及其 C 调用者。调用者每批至多 4,096 个输入，检查输出边界、输入和工作区不变性、拒绝时无写入，以及有效对象之后的清零范围。原生工具在 36 个无效帧或容量测试前后正反序生成 52 份已知样本，共 104 次匹配。输出容量为 512 与 528 字节时均无越界记录。未观察到未对齐存储差异。

[review.json](review.json) 是仅使用小型归档的复验结果。包括 52 份样本、15,052 个逐字节翻转、104 个错误绑定及 156 个损坏的记录。单独用数学公式复算 65,792 张表的摘要。此步骤没有读取完整记录流，因此标注 verifiedArchive 为 false。全量回读使用下面的 grid.py read 命令，本次已从 M5 实际生成的流中重读，结果与生成时核验逐字节一致。

## 构建和信任边界

[build.py](build.py) 使用 [冷启动解释器和已锁定的三个 HIA 模块](../hia_simd_context/build.py)。沿用 [专用启动器](../hia_flag_native/standalone.mjs) 对两个容量操作数的调整，从汇编器源码重建 54c6f1dc 开头的 327,680 字节工具镜像。原始参考解释器的 1,200 万步预算不足以让 260,746 字节的汇编器编译自身。仅对这次固定源码的离线自举设置 2,500 万步上限，未改动生产设置。叶函数工具发码及后续对象封装仍用原预算。专用版与常规版的工具镜像只在启动代码偏移 1001、1009 两字节不同。

[compiler.json](compiler.json) 给出源、汇编器及所有镜像的绑定。专用版生成的 Linux 工具 SHA-256 为 `4fb89dfac5932fd84c755146b7d88525152dd8ff03dc097b794eb9b50e386491`。macOS 适配由已有 HIA 对象写出和平台转换模块完成，检查 ELF、Mach-O、陷阱转换与最终链接的完整 10,040 字节发射器正文。两次独立构建生成的工具逐字节一致。这里只验证机器码生成、静态模型与指定绑定，不包含 x86 实机调用、性能或形式化证明。

## 复验

在 Runtime 根目录运行。依赖相邻 hia_u8_x64_leaf 的原文、check.py 和 objects.json，三者均绑定摘要。小型离线复验使用 Python 标准库。

~~~sh
set -euo pipefail
umask 077
D="$PWD/experiments/hia_u8_x64_grid"
W=$(mktemp -d)
python3 -ISB "$D/review.py" | cmp - "$D/review.json"
~~~

在 Apple Silicon 复建时，H 指向 [Hepta bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa) 可信检出。也可用已核验的 seed.py、assembler.inc、writer.inc 和 driver.inc 目录，替换第一行为 `python3 -ISB "$D/build.py" MODULES "$W/out" --split`。本次使用展开文件方式。匹配的 macOS 链接器和本机镜像是运行条件，其他主机可用可移植重放。

~~~sh
python3 -ISB "$D/build.py" "$H" "$W/out"
(cd "$W/out" && /usr/bin/python3 -ISB "$D/apple.py")
python3 -ISB "$D/grid.py" generate "$W/out/leaf-mac" "$W/records" > "$W/generated.json"
cmp "$W/generated.json" "$D/grid.json"
python3 -ISB "$D/grid.py" read "$W/records" | cmp - "$D/grid.json"
python3 -ISB "$D/capture.py" "$W/out" "$W/records" | cmp - "$D/host.json"
~~~

可移植重放从原 HIA 生成完整对象，校验分组和全流摘要，然后交由 Python 独立解码。这里在 V8 内验证了重放主体和全部字节摘要，未在 M5 上安装 Node。

~~~sh
node "$D/portable.mjs" "$W/portable"
python3 -ISB "$D/grid.py" read "$W/portable" | cmp - "$D/grid.json"
~~~

原始流为 41,424,464 字节，SHA-256 为 `078f6ff490a0985e96a6c7e8c36d4c2155f01bb1e248f81354604f3ac52de782`。每条依次写入 16 字节请求、4 字节小端长度和完整对象。先按 m 从 0 至 255 排序，最后为平方。内部按 b 升序，每个计划先 ELF 后 COFF。每八个 m 合为一组，平方单列末组。为减少仓库体积只保存分组与全流摘要，完整流可按上述两条路径重建。
