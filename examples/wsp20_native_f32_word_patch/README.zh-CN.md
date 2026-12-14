# HIA 原生 binary32 参数位补丁

本例补齐 FP32 参数的类型边界：**校验补丁、检查旧值、复制原缓冲区、写入新参数位，以及逆向恢复，均在实际编译执行的 HIA 内核完成**。它采用 4 字节 little-endian binary32 参数位，不把相邻的 [binary64 内核](../wsp18_native_word_patch/README.md) 冒充 FP32 支持。

首轮实际验收通过 6 次合法调用和 39 次拒绝条件，含最大 16,384-word 包、带符号零、subnormal、有限极值、未编辑 NaN/Inf 位保留、后续记录错误时整个输出保持原样，以及同一内核逆向恢复。本例的 [qualification.json](evidence/qualification.json) 使用明确标注的合成合同样本。随后 [真实 tensor 联通](evidence/checkpoint_packet_integration.json) 又完成 2 次合法调用和 7 次拒绝测试，原生写入 669 个 FP32 word 并完整恢复 3,072 字节。**两类证据均不代表 checkpoint 已通过新的能力或收益验证**。

## 原生与宿主的分工

[`word_patch_f32.pseudo`](word_patch_f32.pseudo) 是可审阅的生成输入；[`word_patch_f32.hepta`](word_patch_f32.hepta) 是实际编译的 HIA 源。只从已固定来源的 HIA 文件导入 `u64` packet 字节读取函数。新写的 32 位读取、写入、finite 检查及两阶段校验逻辑均编译到 HIA machine code。

[`build.py`](build.py) 用固定 commit `4eb5d1242f49745f5bceb2134e2db5f189952478` 的 Hepta Python 编译器直接产生 Linux x86-64 机器码，再通过系统链接器链接共享库。它没有 C/LLVM/Rust 数值代码生成或解释执行 fallback。编译器本身并未自托管。此次模块有 5 个函数、44 个 block、153 个 operation；命名空间为 `wsp20_f32_patch_`，不与既有 binary64 patch 或 LDLᵀ solver 混用符号。

[`api.py`](api.py) 仅负责分配稳定、互不重叠的字节缓冲区、核验共享库身份和同步 FFI 调用。参数位不会转换为 Python float 或 binary64 再写回。独立字节替换参考实现只存在于 [`qualify.py`](qualify.py) 的验收路径，不参与原生写入。

本例不实现 tensor schema、全 checkpoint 身份、允许编辑的 support、模型质量门控、任务预算、持久 artifact 事务或生产指针切换。这些属于宿主和 Runtime 接口的职责。**Runtime 已有 Rust `weight_artifact_patch`、`weight_artifact_restore`、`weight_artifact_linear_forward` 等能力**；此处新增的是 HIA 执行的字节级 FP32 核心，不声称原来缺少持久 artifact 工具，也不声称已把本例接到生产采用链。

## 输入合同

入口接收三个借用缓冲区：只读 base、只读 patch 和可写 output。宿主必须提供真实有效的缓冲区，保持整个同步调用期间的输入稳定，保证可写范围独占且不与输入重叠。output 长度必须与 base 完全相同。

base 是 4 字节 little-endian 参数 word 序列。patch 每条记录仍占 24 字节：

| 字段 | 编码 | 验证 |
|---|---|---|
| word index | little-endian u64 | 严格递增、不能重复、必须小于参数 word 数 |
| expected old bits | little-endian u64 | 高 32 位必须为 0；低 32 位必须逐位等于 base 原值 |
| replacement bits | little-endian u64 | 高 32 位必须为 0；低 32 位直接成为 FP32 新值 |

base 上限 65,536 字节，即 16,384 个 word。patch 上限 393,216 字节，允许在上限内编辑所有参数。base 必须是 4 字节的整倍数；patch 必须是 24 字节整倍数。先检查索引范围再计算偏移，因此 `u64::MAX` 索引不会先参与 word 偏移运算。

两个位字段都必须满足 `bits >> 32 == 0`。这项检查在比较旧值和写入之前进行，**不会静默丢弃高 32 位**。随后检查 exponent：`((bits >> 23) & 255) != 255`。被编辑的旧值与新值都必须有限，以保证合法前向补丁的反向补丁也能通过同一个 finite gate。

`+0`、`−0`、subnormal 和有限最大值均保留原始位模式。expected `+0` 不能匹配实际 `−0`。未被编辑的 word 是不透明字节，包含 NaN 或 Inf 也原样复制；是否允许模型其他参数非有限由宿主的全模型策略决定。

本例有明确的 binary32 wire contract，但没有自动推断 checkpoint dtype。长度可被 4 整除不能证明调用方原 tensor 是 FP32；宿主仍须使用实际 dtype/schema 选择入口。比如普通 binary64 `1.0` 的完整位模式作为新字段会被拒绝，但某些小整数位模式同时能解释成多个 dtype，不能据此识别 tensor 类型。

## 成功、拒绝与逆向恢复

入口第一遍只读，检查全部记录；只有整包验证成功后，第二阶段才复制完整 base 并写入每个新 word。任何合同拒绝都保留 output 调用前的每一个字节，两个输入缓冲区始终不变。空 patch 精确复制 base；三个空缓冲区得到成功的空恒等操作。

| 返回值 | 含义 |
|---|---|
| base 字节数，0–65,536 | 所有编辑成功 |
| `0xffffffff` | 长度、记录完整性或大小上限错误 |
| `0xfffffffe` | 索引不严格递增或重复 |
| `0xfffffffd` | 索引越界 |
| `0xfffffffc` | 原值位模式不匹配 |
| `0xfffffffb` | 被编辑旧值或新值为 NaN/Inf |
| `0xfffffffa` | 旧值或新值字段的高 32 位非零 |

既有 borrowed-buffer ABI 还可以用高位返回其他 foreign-call 错误。宿主应比较完整返回值是否严格等于预期 base 字节数，不能仅按低 32 位判断成功。

对于每个合法 `(index, old, new)`，逆向采用 `(index, new, old)` 并保持索引顺序。前向输出在该位置恰好是 `new`，故旧值匹配；两值均已通过位宽与 finite 检查，逆向仍合法；未编辑 word 两次原样复制。因此同一原生内核的逆向结果与原 base 全字节相等。这个结论依赖声明的稳定、有效缓冲区合同，既不覆盖调用时被并发改写的数据，也不保证进程中断后的文件系统原子性。

## 已执行的验收

[构建收据](evidence/build.json) 记录编译器、HIA 源、机器码和导入来源。编译时对导入 AST 逆重命名做精确比对，再对本模块 namespace 逆变换比对。构建收据的 `native_emitted_not_executed` 保留为构建阶段原始事实；随后 [执行收据](evidence/qualification.json) 才证明本轮实际调用了该 image。

6 次成功覆盖常规局部编辑及逆向、空 patch、全空操作、最大包全量编辑及逆向。39 次拒绝覆盖不完整 base/record、过大包、输出长度不符、越界和最大 u64 索引、重复与降序、stale、带符号零错误匹配、正负 Inf、quiet/signaling NaN、原/新字段高 32 位错误，以及把常规 binary64 值误送进 FP32 packet 的情况。

多条拒绝样本在前面已有合法记录、最后记录才出错，验证了整包拒绝不会留下部分写入。每次同时检查输入未变及 output sentinel 全字节未变。测试只使用合法分配的内存，不涉及无效指针或任意地址探测，也不据此宣称整个语言后端的内存安全证明。

本轮 source SHA-256 为 `3d71648284249dd609b0e020fd1033d8f45355003d5e9de1f2c2e6bf14faef09`，native image SHA-256 为 `5b470d9ea209be06e2e69be7dc4ced55c0f438357b66595737f85a31bf4dc725`。合同验收用时约 0.050 秒，不能与模型训练成本或 GPU 效益作比较。

## 真实训练 checkpoint 的单 tensor 联通

[`checkpoint_packet_integration.py`](checkpoint_packet_integration.py) 读取授权提取器交付的实际 FP32 参数包。提取器已核对原始 parent/child safetensors 身份、tensor schema，并验证导出的参数字节与实际 forward packet 对应字段逐位相同。宿主脚本再绑定私有 manifest 的显式 SHA、提取协议和执行收据，检查两份 tensor 字节哈希、dtype、byte order、shape 与变化数量。

本轮不是自造 FP32 fixture，也没有把历史 fit53 binary64 参数转为 FP32 来代替真实输入。结果为：

| 验证项目 | 实际结果 |
|---|---:|
| 该 tensor 参数 word 数 | 768 |
| 参数总字节数 | 3,072 |
| 逐位变化的 word 数 | 669 |
| 保持原样的 word 数 | 99 |
| 前向/逆向补丁各自字节数 | 16,056 |
| 原生前向输出与记录的 child tensor | 全字节相等 |
| 原生逆向与 parent tensor | 全部 3,072 字节相等 |
| 真实包上的拒绝测试 | 7 / 7 通过，所有输出与输入保持原样 |

七项拒绝为末记录 stale、末记录 high32 非零、末记录 NaN、追加越界索引、追加重复索引、在已经编辑的 tensor 上重放前向补丁，以及对错误 parent 应用逆向补丁。真实包与合成合同验收合计 **8 次成功原生调用、46 次拒绝测试**。

原始 tensor SHA-256 为 `d5a373621c69d9c9b67cf52507fa77889c57041da9749289f8ac6a26dd1158ee`；目标及原生输出 SHA-256 为 `0fd9497da3a574aad9b97d5527487f9d9a07f4339433961c24cff033657bd595`；逆向恢复回到原始哈希。所有身份、源码绑定、状态和计数见 [独立执行收据](evidence/checkpoint_packet_integration.json)。原始位包、具体参数值、补丁位记录和私有 manifest 均保存在公共仓库之外。

**相等性只覆盖这一个 tensor。** 训练后的 child 在其他 B、前级 scorer、ACT 等 tensor 也可能不同，本轮没有用这一个 tensor 的替换重构完整 child artifact。上游提取任务的完整 forward/head replay 一致性是来源证据，不是本轮再次运行了全模型推理。此次原生测试没有 encoder 前向、优化器、任务标签评测、模型质量选择、生产文件写入或 production adoption，也没有独立 quality holdout。

## 重放

从本目录执行；输出目录和执行收据应是新路径，脚本拒绝覆盖既有证据：

```bash
python -B build.py /absolute/Hepta-at-4eb5d124 --out target/new-run
python -B qualify.py --target target/new-run --report target/new-run/qualification.json
```

直接接入授权 FP32 位包时，调用宿主 API：

```python
from pathlib import Path
from api import NativePatchF32, patch

native = NativePatchF32(Path("target/new-run"))
# base 是实际 schema 明确为 FP32 的 little-endian 原始字节。
# records 是排序后的 (index, exact_old_u32, exact_new_u32)。
candidate = native.apply(base, patch(records))
restored = native.apply(candidate, patch([(i, new, old) for i, old, new in records]))
assert restored == base
```

若具备同一授权实际输入及提取收据，可以重放单 tensor 联通。所有私有参数输出必须进入仓库之外的新目录；`--manifest-sha256` 应是明确选定的来源身份，不能为了让错误来源通过而随意更新：

```bash
python -B checkpoint_packet_integration.py \
  --target target/new-run \
  --manifest /authorized/private-packet/manifest.json \
  --manifest-sha256 EXPECTED_PRIVATE_MANIFEST_SHA256 \
  --extraction-report /authorized/extraction_result.json \
  --extraction-protocol /authorized/protocol.json \
  --private-out /outside-this-repository/fresh-private-run \
  --report target/new-run/checkpoint_packet_integration.json
```

schema 解析、checkpoint 哈希验证、候选计算、前向评估和结果持久化应在调用前后显式实施。原生按位写入证明“写入的参数确实是所指定的参数”，不证明该编辑改善模型，也不把测试内存中的逆向恢复称为生产回滚。
