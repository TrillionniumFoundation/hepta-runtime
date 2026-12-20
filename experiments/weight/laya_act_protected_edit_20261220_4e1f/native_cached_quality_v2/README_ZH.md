# 实际 ACT：HIA 质量拒绝驱动原 owner 恢复

**已经真实执行并通过独立复核：HIA 返回 0，自动触发原 owner 恢复。** 两次 owner 调用加一次 HIA 质量函数调用，墙钟 2.112510801 秒。这个独立本地事件把已验证的六参数 HIA 质量谓词接入真实 protected adapter 的消费流程。原科学输入来自 pocket，执行环境是本地 Linux x86-64。原 desktop 的 4-call 事务完整保留；Python-only 两次调用协议只完成准备和测试，实际 owner 调用为 0。

## 精确执行范围

原 owner 二进制 `0657c751…`、F32 kernel `3328b268…` 和 profile `c2ac4c38…` 已在本地重新通过原 12-call 资格，收据 SHA 为 `061ee95af813a17e3b5b4056dd2e619159b89c536a7ab0cd8cce8ffe65ab6205`。该资格和实际候选事件分开计数。

候选事件最多 2 次 owner 调用和 1 次 HIA 质量函数调用，不运行模型、训练器、编码器或新的范数计算。复用原 owner 的 artifact store、journal、F32 patch 与 restore，没有增加另一套发布器。

```mermaid
flowchart TD
 A["绑定原缓存、候选与完整预算"] --> B["原 owner 生成候选产物"]
 B --> C["真实 HIA 决策与 Python 独立对照"]
 C -->|"拒绝、无效、错误或差异"| D["原 owner 生成源字节恢复产物"]
 C -->|"严格改善且两者一致"| E["仅保留隔离产物"]
```

restore 是生成与 source 完整字节相同的隔离恢复 artifact。原 source、生产模型与 incumbent pointer 始终不变；本事件不宣称生产切换或在线模型回滚。

## 原生谓词与输入绑定

HIA 来源与独立 supplied-ELF 验证见 [固定 commit 的谓词实验](https://github.com/TrillionniumFoundation/hepta-runtime/tree/e30f7e51ae8a5a0dde387919268663aa57beb89d/experiments/weight/hia_act_quality_predicate_20261220_4e1f)。当前 consumer 读取该已有资格，不重新执行 SMT 或 20 个 native cases。

| 对象 | SHA256 |
|---|---|
| HIA ELF，13720 字节 | `e0771b2e10a8eff25718c12b8d1df6b331dbd1e63db0588986747801099d53be` |
| 原 HIA 源码 | `c957573d4e6d918c57600c3e40fa69f95e10ca1d36d15cca392e4e84adac64a4` |
| canonical Core | `fac8a50d162b1d43070813b62d248917ab852379ca2995376f94734120a33475` |
| supplied-ELF 验证 | `bd13b8b5264ceca51570c819167db9e7e015a97a1ff15fd82aa693716f50b3d8` |
| 独立消费协议 | `ca94d7749001735146ac7abde895f11872ee569c736a2839fe8868956c57b52e` |
| consumer | `77fdbdb8a5d477e5c028e20691eeb7b212e1fe6a0420c4392fa9e533ebb8bea5` |
| 一次调用子进程 | `0f8e4483cfb4caa59399555f2c7a85cfb325628e5d03a07c64a4441075710214` |

ABI 为 `act_quality_gate(c_wrong, c_escalate, b_wrong, b_escalate, n, guards)`，六个 `u32`，返回一个 `u32`。0 表示拒绝，1 表示仅可研究保留，2 表示计数输入无效。`n` 在 1 到 1,000,000 内，双方错误接纳数加升级数不能超过 n。

guard 的位 0 来自已经验证的身份与相同行序，位 1 来自双方原完整三层预算，位 2 来自 64 个保护 ACT 输出词不变。HIA 要求 guards 精确等于 7，再判断 `6*c_wrong+c_escalate < 6*b_wrong+b_escalate`。

本次参数由原 `verify_cache` 返回的计数产生，精确为 `(0,40,0,40,40,7)`。双方原始成本均为 `1/2`。这些数值与标签已经曝光，本协议不属于盲预注册，也不产生新的 OOS 证据。

## 调用与失败语义

原 owner patch 完成并核对 9988 字节候选 SHA 后，consumer 写出实际计数请求，再启动一个有 10 秒限制的子进程加载固定 ELF。子进程使用 `RTLD_NOW`、六个 `ctypes.c_uint32` 参数和一个 `c_uint32` 返回值；前后复核 ELF 字节。父进程验证子进程状态、参数、协议 SHA、请求 SHA 与 native 返回。

Python 有理数成本谓词只作独立比较。native 返回 0 时进入恢复；返回 1 必须和 Python 的严格改善结果一致才可隔离保留；返回 2、加载失败、超时或任何比较差异都明确拒绝。错误情况下会保留原请求与错误输出，尝试用已经获得的合法 artifact ID 执行原 restore，并将事件标记为 native-gate failure，不把 Python 回退包装成 HIA 成功。

## 验证层次

原缓存 consumer 的 9 项测试、当前绑定层的 6 项测试和原 HIA 的 20 项 native tests 分别计数。当前 6 项测试不加载 ELF，不调用 owner 或模型；它们检查真实参数顺序、原拒绝一致性、差异拒绝、加载错误/无效结果拒绝、三个外部 guard 位，以及合成严格改善只能隔离保留。

首次实际执行于 2026-12-20 09:57:30.850 America/New_York 启动并成功退出。`RESULT.json` SHA 为 `5a19914c628da85c186950147f451d74ab10b52a88056069a1bf6606c01c6b2f`，gate SHA 为 `9214a31f191bbb787fe68471cb20c7c02ef727b830ac61d3d960a0c7b3bfa8e0`。独立验证 SHA 为 `6e03728c8a40d67526f4472777420b73bc4ca5370bf124fbff7d159b6f60d2cf`；该 verifier 没有调用模型、owner 或 HIA。

完整 9988 字节候选与 protected 输入相同，恢复产物与原 source 相同。仅两个 tensor 的 66 个 F32 词发生变化，本候选实际有 264 个不同字节；不要沿用旧 unprotected 事件的 262 字节。原 journal 的 intent/outcome、576-bit 精确因子预算、反向词交换、真实 artifact ID 及绑定 gate SHA 的 restore request 均独立核对通过。原 source、生产指针、原 desktop 事件没有变化。

HIA 的验证范围是该有限整数函数的 Core 到固定 ELF refinement；身份、范数和保护输入是由 Python/cache 建立的外部前提，不是 HIA 证明的模型正确性。这里没有证明完整系统都由 HIA 实现，没有新增 Trader 未来窗口、PRICE 预测质量、NDU 或模型能力收益。
