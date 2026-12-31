# HIA WSP 宿主回执严格类型适配器

日期：2026-12-31，America/New_York。

本次增加可复用的 `StrictReceiptBackend`，在原 HIA backend 与持久参数 owner / native selector 之间核对规范回执。它补足保留研究组件的消费边界，不改历史 HIA 核、冻结源码、既有 SQLite 数据或正式 MCP 路由。生产接入、默认 profile 激活和真实模型质量仍需独立验证。

## 实际发现与范围

当前 Runtime `main` 读取基线为 `2c23c7f0e7d4025c74fd4e06e79724c695d49fdc`。`hia_bounded_selector_20261222_a467` 中的 `SnapshotOwner`、`PagedF32Owner` 和 `NativeSelector` 对部分 backend 返回字段使用 Python 值相等；因此 `False == 0`、`0.0 == 0` 可把非规范返回值或 buffer argument 当成正确整数。

原 F32/F64 buffer owner 可接收 `values=[False]` 和 `values=[0.0]`；原 owner 与 selector 可把 buffer argument `False/True` 或 `0.0/1.0` 当作 `0/1`。在合成 backend 输出字节本身正确时，这些回执能进入原 `stage` 的 SQLite 完成记录或 selector 结果。它们违反精确 wire 类型合同，但本次没有发现或声称错误权重字节绕过完整候选 SHA/写集检查。

需要明确两点：

- **真实 HIA lease generation 是规范十进制字符串**，例如 `"1"`。本结果不声称 `False == 0` 能绕过真实 lease 代际检查。新适配器把该既有字符串合同也显式验证。
- 原 `LeasedBackend.scalar_batch` 已检查原生单词为严格整数；注入坏 scalar 回执测试验证的是其下游 owner 的防御边界，不是证明既有真实 native runner 会产生这类回执。Python tuple 也是本地 backend 形状故障，不是 JSON 可传输值。

最新版 `hepta-private-ci/research/wsp_checkpoint_bridge_20261229_c072/WSP_IMPLEMENTATION_CONTRACT_ZH.md` 所述正式 checkpoint 线使用 Rust artifact/guard/journal 与独立 HIA 质量核，不调用这些 Python 研究 owner。仓内引用检查仅发现相关研究资格驱动及 cost owner 使用它们；不能把本发现改称正式 Rust MCP 路由漏洞。

## 修复机制

适配器以原三种 buffer ABI 和 F32 scalar-page 回执为范围，保留既有 backend 的执行权限、artifact 读写和数值实现：

1. 对原 lease 做不可变 JSON 快照，并用另一份副本交给 backend，防止 backend 改写其自身比较基准。
2. 验证 artifact 完整规范身份、原代际、严格 `termination_confirmed=True`、返回状态、精确整数数组及两份 buffer 的位置/种类/身份。
3. 拒绝 bool/float 冒充整数、NaN/Inf、非 JSON 容器、错误长度和非法状态值。对于原 scalar-page 合法格式，不要求它没有的 `status` 字段；如果提供则须为 `returned`。
4. 原 `PagedF32Owner` / `SnapshotOwner` 继续负责完整输入输出字节、写集、候选摘要与逆操作。适配器不重算选中候选，也不提供自报的质量接受值。
5. 坏回执抛出 `NativeReceiptError`，由原 owner 记录 unknown 并保留 reservation。该状态不能转换成已完成拒绝或成功回滚。

规范的 native returned refusal 保留原行为：例如旧字失配使 owner 以完成的拒绝结束，并保持原参数。规范成功与原 selector 的数值排序不变。

## 实际资格结果

运行命令：

```sh
python3 qualify_receipts.py \
  --repo /absolute/path/to/hepta-runtime \
  --out /absolute/new/path/QUALIFICATION.json
```

结果文件为 create-only，防止覆盖原执行。测试从原仓库导入七份 SHA 固定源码，直接调用原 owner 的 `initialize`、`stage`、`decide` 和 selector 的 `select`。每个 owner 使用独立 SQLite namespace。backend 明确是 Python 数值参考和回执故障注入夹具；未运行新 HIA 编译器、原生核或真实模型。

| 项目 | 本次结果 |
| --- | ---: |
| 宿主合同检查 | 289 通过 |
| 原版/新适配器并排的坏回执案例 | 175 |
| 原实现接受的非规范回执案例 | 27 |
| 新适配器接受上述坏回执 | 0 |
| 继承的 selector 规范字节案例 | 102，输出和回执均不变 |
| 三种 owner 的规范成功与已知拒绝 | 6 通过 |
| F32 buffer/scalar 正常 inverse 与坏 inverse | 6 通过 |
| 实际墙钟 | 1.408587712 秒 |
| 新 HIA / 模型前向 / 训练步 / 生产改动 | 全部 0 |

175 项坏回执中，所有失败 stage 均保持原参数 artifact 与代际，候选发布次数和质量回调次数均为 0，unknown reservation 保留。坏 inverse 不产生“完整父对象已恢复”的完成回执；F32 原父对象继续有效。27 项旧接受分布为 F32 buffer 7、F32 scalar 7、F64 buffer 7、selector 6。它们是不同消费路径的合同检查，不是 27 个模型质量缺陷。

`QUALIFICATION.json` 保存所有逐项结果、七份原源码身份及实际运行的修复/资格源码 SHA。它不复用旧 native 实验的成功来声明新 adapter 已接入正式运行。

## 接入方式

对新隔离 namespace，将原 backend 包在适配器中，传给既有类即可：

```python
from strict_receipt_backend import StrictReceiptBackend

backend = StrictReceiptBackend(existing_leased_backend)
owner = PagedF32Owner(new_database_path, backend, quality_validator=trusted_checker)
selector = NativeSelector(backend, retained_code_lease)
```

原 cost-owner 的 `paged_owner.py` 与本次已测试版本完全同 SHA，因此底层消费者边界相同；本次没有重跑其 OS 看门狗、进程死亡或预算归集资格。生产使用前仍须用实际 installed worker/backend/profile 和完整模型证据单独验证组合路径。

旧操作记录保留原源码身份。本补丁不能用来把旧 unknown 状态清空或给历史未完成请求补写成功；已有操作应由其原 owner 和恢复协议完成对账。
