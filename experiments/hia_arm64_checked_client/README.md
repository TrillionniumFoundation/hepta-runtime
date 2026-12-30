# Agent 在选用 ARM64 对象前重新核对机器指令

[客户端](guarded.py)在一次 [MCP 会话](../hia_arm64_diagnostics)内汇编原文，诊断显式寄存器提案，再要求比较工具核对原文、Core、目标对象和收益。比较通过后，客户端从读回的同一对象提取指令字。它使用 [Hepta 3d97284 的 Lean 检查器](https://github.com/TrillionniumFoundation/Hepta/tree/3d972841bf74e33b67fa88c916c32548e1bc2877/experiments/hia_arm64_leaf_frame) 为当前提案重新检查一条定理。无需在服务中加入新的 MCP 方法。

两项检查各自有明确边界。

- 比较工具用 Z3 核对限定的无副作用 u32 叶函数返回值。目标为文本长度、对象长度或栈用量等服务实际接受的指标，单位见 describe。阈值不代表运行时间。
- Lean 4.19.0 在所建模的 ARM64 指令子集上证明只依赖声明的参数，保留 X10 及以上、栈指针和存储内容，并返回至入口 X30。客户端核对模型、目标、参数数目、导出名、计划、对象、正文位置、长度和摘要。没有证明一般内存程序、编译链、硬件或加载器正确。

## 复验和接入

采用 Linux x86-64、QEMU AArch64、含 z3-solver 4.15.4 的 Python 3.14 解释器 Z，先按[安装说明](../hia_arm64_diagnostics)准备九工具套件。KIT 的清单摘要必须为 926ad67718796f336ee96312e0ef63823962c5254d21fdd3ab06b57088c78d61。H、R、KIT、LEAN 为两个检出目录、该套件和 Lean 可执行文件的绝对路径。T 为新的私有临时目录。

```sh
set -eu
D="$R/experiments/hia_arm64_checked_client"
"$Z" -ISB "$D/check.py" "$KIT" "$H" "$LEAN" | cmp - "$D/results.json"
"$Z" -ISB "$D/guarded.py" "$KIT" "$H" "$LEAN" describe > "$T/help.json"
python3.12 -ISB -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["leaf"]["example"]))' < "$T/help.json" > "$T/request.json"
"$Z" -ISB "$D/guarded.py" "$KIT" "$H" "$LEAN" < "$T/request.json" > "$T/decision.json"
"$Z" -ISB "$D/guarded.py" "$KIT" "$H" "$LEAN" artifact < "$T/request.json" > "$T/selected.o"
python3.12 -ISB - "$T" <<'PY'
from pathlib import Path
import hashlib,json,sys
d = Path(sys.argv[1])
r = json.loads((d/"decision.json").read_bytes())
assert r["artifact"] == hashlib.sha256((d/"selected.o").read_bytes()).hexdigest()
print(r["action"],r["reason"])
PY
```

每次调用重新检查，客户端从未加载或执行提案。无效指令、反例和未达门槛会保留原始对象。Lean 不可用、超时、证据不全或与所选对象不匹配也会回到原件。输入结构或服务协议错误可使整个请求失败，调用方须检查退出状态。长期会话可使用 Agent 上下文管理器，choose 同时返回决定与对象。

## 实测

[回归](check.py)使用同一对参数函数的三种等价计划，覆盖 Linux、Android、macOS、iOS 设备、Windows 五个 ARM64 目标。15 次选用都实际调用证明器。另有 20 次保留原件，分别覆盖主动保留、未定义寄存器、错误常量和高门槛。12 次证据失败中包含模拟的异常或缺字段以及真实的缺失工具路径，随后恢复正常选择。[结果](results.json)保留具体绑定。五个目标均在 Linux 主机产生对象，未在五个操作系统上运行。
