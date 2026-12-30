# hia-asm.v1 和 v2 在 V8 中生成 Android ARM64 ELF

以[共享解释器](../hia_arm64_portable/portable.mjs)运行 Hepta 的四份原始 HIA 文本。输入是一个显式选名的直线整数函数，输出是带 AArch64 代码、符号、节表和非执行栈标记的 ELF64 ET_REL 字节。此处选择 `aarch64-linux-android` 对象配置，没有启动返回对象、调用系统服务或通过设备验收。

| HIA 原件 | 输入 | 输出 |
|---|---|---|
| h201 assembly_core_frontend | v1 或 v2 汇编文本 | Core JSON |
| h198 arm64_scalar_packet | 原始 Core 字节 | 保留名字和位宽的 HIALOW01 |
| h197 arm64_scalar_lowering | 上一步的实际包 | 帧大小与 AArch64 指令 |
| h196 arm64_object_container | HIAA64O1 描述、原符号和实际指令 | 带长度的完整对象 |

[适配器](scalar.mjs)显式核对调用方选定的符号、可见性和有限标量签名。HIALOW01 不携带公共符号，适配器从同一份 Core 取名，为 h196 填入描述头和长度。h197、h196 成功时返回值为 0，实际长度另由 8 字节工作区传递。脚本检查所有长度并去掉最外层 8 字节长度字段。生产链不调用宿主指令生成器或 ELF 写入器。整个编排仍需要 JavaScript。

## 使用

H 是 [Hepta dce6ad09](https://github.com/TrillionniumFoundation/Hepta/tree/dce6ad09d80f1770a1151fac375a0557c23afaac) 检出，R 是含本目录与 [c90bc378 共享解释器](https://github.com/TrillionniumFoundation/hepta-runtime/blob/c90bc3782af9d65fd18bc7cb9dc9d0b7421d7d77/experiments/hia_arm64_portable/portable.mjs) 的 Runtime 检出。需要 Node.js 20 或更新版本。命令只读固定的[受信工具文件](inputs.json)和标准输入。

```sh
set -eo pipefail
D="$R/experiments/hia_portable_scalars"
node "$D/run.mjs" "$H" test | cmp - "$D/results.json"
node "$D/run.mjs" "$H" assemble aarch64-linux-android combine > combine.o <<'HIA'
hia-asm.v2 hepta.hia.program.v8 sample
exports(combine)
fn combine(left:u32,right:u32) -> (u32) effects() entry(e)
block e(*)
  factor:u32 = const 65537
  part:u32 = int.mul.wrap(left,factor)
  y:u32 = int.add.wrap(part,right)
  ret(y)
end
HIA
```

示例计算 `(left × 65537 + right) mod 2³²`，得到 856 字节对象。仅在退出码 0 时使用标准输出。JavaScript 可用 `scalarPipeline({frontend,packet,lower,write}).assemble(source,selected)`。四个入参分别是 共享 `threeBufferProgram` 解析已校验原文得到的函数。已有同形紧凑 Core 字节可调用 `fromCore(bytes,selected)`。返回的 `bytes` 是完整 ELF，`wrapped` 含观察协议长度，`core`、`packet`、`code` 可逐层检查。

## 支持边界

- 仅程序 v8、单一函数、单块、无效果、单一无符号整数返回。可有零至六个 u8、u32 或 u64 参数。操作限 const 与 add、sub、mul 的 wrap 形式。支持单函数隐式标量入口或只导出该函数。拒绝空导出、保留名称和选名不一致。
- 输入上限 8,192 个 ASCII 字节。局部适配只接收 h201 的紧凑 Core 表示，最多 16,384 字节。常数用原始十进制及 BigInt 核对。该过程不使用 Number 重新序列化 u64。完整 Core 语义验证、一般控制流、任意函数间调用和对象链接不在这里。
- 工具解释逐段限 3,000,000 步。前两段各有 65,536 字节输出、131,072 字节工作区。后两段输出为 2,480 与 4,104 字节，各有 8 字节工作区。格式允许至多 64 个操作，预算可能更早耗尽。本次 16 操作通过，32 操作的连续加法触及步数上限并拒绝。

## 核对

[实测](results.json)使用四份固定原文、V8 与共享解释器。[重放](replay.mjs)覆盖 9 个算例的 v1、v2 共 18 份源码和 15,360 字节输出。每对源码的 Core 相同。全部 HIALOW01、帧大小、各条指令与完整 ELF 均和[独立参考](model.mjs)逐字节比对。参考按 Hepta 既有 Python 模型的字段与指令公式，从算例参数另行生成，不读取被测指令。测试包含 0 参、6 参、2⁶⁴−1 和更名。另有 13 个入口拒绝、2 个内部帧拒绝、1 个预算拒绝。

前三个 v2 算例对照 [Linux ARM64 工具历史记录](https://github.com/TrillionniumFoundation/Hepta/tree/dce6ad09d80f1770a1151fac375a0557c23afaac/experiments/hia_arm64_elf_calls)的各段尺寸和状态。Node 入口额外核对原始 v2 及四段 SHA-256，其中最后一项包含 8 字节长度。当前 V8 环境实测了共享解释器和逐字节模型，尚未启动 Node 或重新跑原生编译器。
