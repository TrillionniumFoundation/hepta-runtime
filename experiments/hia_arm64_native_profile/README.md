# 用 HIA 程序复核 Agent 的计时决策

[原版八工具](../hia_arm64_profile_mcp)验证原文、目标、等价性、实际对象和测量上下文。这里将配对计时的判定写入 [HIA 原文](https://github.com/TrillionniumFoundation/Hepta/tree/461e5ec5766b92df4757ffd2afa563ced32ec26d/experiments/hia_arm64_trial_gate)，用已安装的 HIA 汇编器直接生成 Linux AArch64 程序。两项证明均已通过并且选项需要比较耗时时，工具会把四个种子下的 384 对历史耗时送给这个程序。

- [服务代码](native.py)对照两条实现给出的 16 个链接次序计数、4 个种子结果和最终选择。检查器读取本地固定记录，调用者不能上传时间。程序输出掩码为 15 且原有条件也通过时，才可因耗时选择挑战方案。
- 返回的 `decision.hia_trial` 包含检查器摘要、输入输出摘要、计数、掩码和选择。程序无法返回可确认结果时，重新生成并核对基线，返回 `KeepBaseline` 和 `trial_unconfirmed`。安装内容完整性校验不通过时整个服务可以拒绝启动。
- 该路径仍用 Python 组织工具调用，仍需 Z3 复核支持范围内的返回值。HIA 核验计时规则，无法证明硬件身份、测量代表性或绝对安全。原试验针对 Apple M5 上 16 个固定程序。这里在 Linux 上重放数据，没有重新测量候选，也不执行或部署用户产物。

## 安装和复测

使用 Linux x86-64、patch、/usr/bin/qemu-aarch64 和 Python 3.12。H 指向[固定 Hepta 修订](https://github.com/TrillionniumFoundation/Hepta/tree/461e5ec5766b92df4757ffd2afa563ced32ec26d)，R 指向本仓。K 是新的私有路径。Z 是装有 z3-solver 4.15.4 的 Python。安装器可选第三个参数为已验证的原版八工具目录。两条路径的 31 项文件完全相同，SHA256SUMS 摘要均为 `a4782e421d672567a6a2b9be53eb2e1cfdf0ca9eb85858ecaf7404fe2ad44b0d`。

```bash
set -euo pipefail
umask 077
D="$R/experiments/hia_arm64_native_profile"
P="$R/experiments/hia_arm64_profile_mcp"
python3.12 -ISB "$D/install.py" "$H" "$K"
"$Z" -ISB "$K/client.py" describe > describe.json
python3 -ISB -c 'import json,sys;print(json.dumps(json.load(sys.stdin)["profile"]["example"]))' < describe.json > request.json
"$Z" -ISB "$K/client.py" profile < request.json
"$Z" -ISB "$D/check.py" "$K" | cmp - "$D/receipts.json"
"$Z" -ISB "$P/check.py" "$K" | cmp - "$P/check.json"
```

在 Agent 中使用 stdio 命令 `"$Z" -ISB "$K/server.py"`，先读 `hia_cross_describe` 的 profile，再用 `hia_arm64_profile_choice` 传入原文、目标、原寄存器计划、挑战计划、上下文摘要和最低收益。按同会话 generation 与对象摘要调用 `hia_cross_read` 读取结果。

[两次核对](receipts.json)各读取 48 个产物。8 个未变的寄存器计划直接保留。其余 8 个程序各跑 5 档阈值，36 次保留原方案，4 次采用挑战方案。4 次选择来自 2 个程序各 2 档阈值。另在测试对象内分别模拟超时、空返回、标签、阈值、掩码、首个和末个计数不一致，7 次都核对了回退后的完整原始对象。[测试代码](check.py)不在服务中增加调试参数。
