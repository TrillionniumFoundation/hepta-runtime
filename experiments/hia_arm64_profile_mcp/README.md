# 用独立复测筛选等长的寄存器计划

[等长计划](../hia_arm64_shift_mcp)中，8 个算例有新方案，另 8 个保持原件作为对照。初始 192 轮中 7 个改写通过了之后制定的规则。[固定入选记录](frozen.json)后，再用两组新种子、共 192 轮复测。**7 个入选方案中只有 2 个再次达标。** 因而此接口在 16 个上下文中保留 14 个原寄存器计划。新方案仅用于 bitcase0_31 和 bitcase1_31。这两个例子是同一算术语义的不同控制流写法。

## 规则与复验范围

每一轮按同一函数计算新旧寄存器计划耗时。至少节省 5% 才记一次达标。每个种子有 96 轮，须至少 64 轮达标，且 4 种链接次序各自 24 轮中至少 13 轮达标。两组初始种子、两组新种子都需要通过。第二次测量不得更改规则或恢复此前被拒绝的候选。门槛是本实验的保守决策规则，未作统计显著性承诺。

复测沿用同一台 Apple M5、macOS 26.6.2、同一工具链、相同对象和相同的 262144 次依赖调用。只更换初值与轮次顺序。每种链接次序覆盖 24 种调用顺序。无固定频率或核心。两次测量的初值互不重叠。此处独立指新种子与先固定决策，不包含不同设备、不同操作者、不同业务负载或另一个模型。

| 初次筛选和复测结果 | 个数 | 工具决策 |
|---|---:|---|
| 计划和对象未改变 | 8 | KeepPrior |
| 乘 7 的改写在初始组未达标 | 1 | KeepPrior |
| 初始入选，复测未同时满足门槛 | 5 | KeepPrior |
| 两轮均满足所有门槛 | 2 | SelectCandidate |

[策略](policy.py)、[复测驱动](fresh.py)、[结果](replay.json)、[原始计时](paired.jsonl)、[构建](quad.json)、[汇编循环核对](loops.json)和[分组统计](summary.json)供复核。初次计时为同级目录 hia_arm64_shift_mcp 下的同名数据。初次筛选规则使用了初次结果，初次表现不应视为独立验证。

## 在 Agent 中使用

[安装器](install.py)在[移位版](../hia_arm64_shift_mcp)上增加第八项工具 `hia_arm64_profile_choice`，其余七项工具保留。H 指向 [Hepta](https://github.com/TrillionniumFoundation/Hepta/tree/76a03c23d98117191a4d32d884cfb1cd5ffa4dae) 或包含同一工具来源的可信检出。R 指向本仓。K 是新的私有目录，Z 是安装 z3-solver 4.15.4 的 Python。构建与运行使用 Linux x86-64、patch 和 /usr/bin/qemu-aarch64。

```bash
set -euo pipefail
umask 077
D="$R/experiments/hia_arm64_profile_mcp"
python3.12 -ISB "$D/install.py" "$H" "$K"
"$Z" -ISB "$K/client.py" describe > describe.json
python3 -ISB -c 'import json,sys;print(json.dumps(json.load(sys.stdin)["profile"]["example"]))' < describe.json > request.json
"$Z" -ISB "$K/client.py" profile < request.json
"$Z" -IB "$D/check.py" "$K" | cmp - "$D/check.json"
python3.12 -ISB "$D/fresh.py" check "$D" | cmp - "$D/replay.json"
```

安装器可选第三个参数指定已核验的七工具移位版。两种安装方法的 SHA256SUMS 摘要为 `945f5b70b326225e0dfd53de025537fe345c2f0a35db8b47133e92330d8db775`。在 Agent 中注册 stdio 命令 `"$Z" -ISB "$K/server.py"`。先从 `hia_cross_describe` 读取 profile 约定，核对运行场景后再提交。

- source 和 target 是原文及明确的目标。prior 和 plan 分别为原寄存器计划和挑战计划。context_sha256 标识所用历史试验，不能充当设备身份证明。minimum_ppm 可从 50000 至 999999，提高门槛时对所有计时记录重新计算。
- [选择器](choices.py)核对来源、目标和两个计划。每个可选计划都须通过[同一 Core 和实际对象的等价检查](../hia_arm64_leaf_mcp)。原文未登记、原计划无证明或上下文不同，返回可构建的原始 HIA 对象。挑战计划未登记、未证成或性能不达标时，保留已验证的原计划。读取 decision、sha256 和 generation 后用同会话的 hia_cross_read 读取字节。
- [测试](check.json)含 29 次完整读取、58 页和 5 条额外请求拒绝。另在无求解器环境中确认返回 KeepBaseline。此工具不接受用户上报的计时数字，不调用测量程序，不执行或部署产物。speed_measured 为 false 表示本次请求没有测时，used_measurements 标明是否读取了固定历史结果。
- 该工具仅支持已登记的 16 份 HIA 原文和两个特定版本。若对新程序、CPU、操作系统、调用环境或数据分布作优化，需单独构建符合该场景的新对照记录。目前没有后台探索、跨设备迁移或自动应用机制。

## 重跑实机实验

用前一批的受信 Mac 汇编器、工具链和私有新目录 W。重跑结果会随机器状态变化，不能要求耗时哈希相同。下列命令复用已冻结的规则和候选，生成另一次观察。

```bash
python3 -ISB "$D/fresh.py" measure "$ASSEMBLER" "$W/observed"
python3 -ISB "$D/fresh.py" check "$W/observed"
python3 -ISB "$R/experiments/hia_arm64_shift_mcp/paired.py" "$W/observed" loops
```
