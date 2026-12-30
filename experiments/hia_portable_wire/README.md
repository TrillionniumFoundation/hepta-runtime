# 续传 JSON 状态和双段打包

[实测收据](results.json)来自无宿主文件接口的 V8。共享[解释器](../hia_arm64_portable/portable.mjs)在内存读取三份原始 HIA 工具 h350、h351、h352，另复用[标量流水线](../hia_portable_scalars)的四份原文。脚本只把生成物当作字节。没有执行任何返回包、代码或对象。

## 重放

使用包含这组工具的 Runtime 源码树和 [Hepta dce6ad09](https://github.com/TrillionniumFoundation/Hepta/tree/dce6ad09d80f1770a1151fac375a0557c23afaac)。在 Runtime 根目录运行，H 指向 Hepta 根目录。Node 不需安装额外包。入口对七份原文逐一检查长度、Git blob ID 和 SHA-256。

```sh
set -eo pipefail
D=experiments/hia_portable_wire
node "$D/run.mjs" "$H" | cmp - "$D/results.json"
for name in hia_portable_scalars hia_portable_objects
do
  P="experiments/$name"
  node "$P/run.mjs" "$H" test | cmp - "$P/results.json"
done
```

## 三缓冲接口

共享解释器保留原有五个位置参数、默认值和返回结构。增加的两个参数仅在 full 严格为 true 时接受。调用方必须使用经过审核的 HIA 工具原文。

```js
const step = threeBufferProgram(trustedSource)
const first = step(input, capacity, budget, workSize, true)
const next = step(reply, capacity, budget, workSize, true, first.out, first.work)
```

可省略任一快照，对应区域清零。传入时必须是大小完全匹配的 Uint8Array。每次调用重新分配并复制，两个快照即使来自同一个视图也不会互相修改。调用期间外部不得并发改写缓冲区。每次返回 n、out、work 和 steps。n 的含义由工具 ABI 定义。缺少工作区或序号不匹配时，h350 对本组续传分别返回 199。

## 核对范围

- [观察器](wire.mjs)只传递受控图内的类型、句柄、子项、码点、整数绝对值的 32 位小端字与位数限制。HIAWIR02 由 h350 决定遍历、转义、键序和拒绝。观察器限测试图，不接受外部对象、属性访问器、浮点渲染器或任意回调。每次调用上限 300 万解释器步，每会话最多 1,200 次和 5,000 万步，输出容量至多 512 字节。脚本执行的 8 个会话共 856 次交换和 3,657,095 个 V8 解释器步。另做独立的丢状态和错序检查。步数计法与 Core VM 不同。
- 对照中文和补充平面字符、20 位负整数、布尔和空值。验证输出顺序和 ASCII 转义，核对键碰撞 107、循环 104、字符串长度 108、编码超限 116。四个成功输入还逐项核对既有 ARM64 客体输出 SHA-256，收据摘要见 [Node 入口](run.mjs)。
- h201 读入返回 37 或 73 的无参 f0。h350 重新编码为键有序的 Core。h198、h197、h196 分别从原始和重新排序后的 Core 产生逐字节相同的包、代码与完整 728 字节 Android ARM64 ELF。两种常量各与独立参考对照。此处经 JSON.parse 的两个算例仅含精确小整数，未把任意 u64 降成 Number。
- h351 对两段不等长标记按两种顺序、三种格式写入 HIAKWB01。h352 直接消费真实帧。完整平坦格式 404 字节、ELF ET_REL 984 字节、ELF ET_EXEC 946 字节逐一和[独立布局](layout.mjs)核对。测试标记是 3 和 6 字节的惰性数据，区别于原生试验中的算术载荷。另测错误模式、空段、容量、截断与标志。六个包均未交给加载器。
- [回归检查](replay.mjs)覆盖老调用、新旧结果一致、独立及共用快照、非零视图偏移、5 个参数拒绝。V8 也重新跑过既有 18 个标量输入和 240 份寄存器对象测试，结果与原记录相同。本轮在 V8 重放了测试和历史摘要检查，未启动 Node 的文件入口。

## 固定模板

[模板数据](templates.json)用于期望值。它由 Hepta 上述版本的 Python 参考生成器取得，运行测试时无需 Python。以下代码在指定 Hepta 源码根运行，输出应与文件一致。

```python
import json
from tools.generate_hia_selfhost_keyword_modules import adapter_template
from tools.hia_selfhost_keyword_delivery import executable_template

def snapshot(fn):
    data, holes = fn()
    return dict(holes=holes, prefix=data.hex())

print(json.dumps([snapshot(fn) for fn in (adapter_template,executable_template)],
                 sort_keys=True,indent=2))
```
