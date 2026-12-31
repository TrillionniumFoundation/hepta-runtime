# F64 改动后的 REA 当前源码投影修复

## 结论与适用范围

在准确提交 `32744fdc8ab280f2127d4f4f7c5314af3474adea` 的独立 ROG checkout 中，原 `check-mapping` 失败已复现并定位。候选只更新原发现目录中 `LEDGER.json` 的 **5 个当前源码投影标量**：两份源码的字节数、SHA-256，以及汇总 source manifest SHA。原检查通过；29 项 ledger 回归与 9 项 capture 回归全部通过，0 跳过。原 capture 校验通过，严格 parity 检查仍按预期返回退出码 3。

这是离线映射一致性修复。没有修改运行中的服务、模型、交易控制、目录快照或资格结论。完整 Rust CI 未在本次小型修复中重复执行；新提交仍须由正常 CI 检查。

## 精确差异

| 当前映射源码 | 原字节数 | 新字节数 | 新 SHA-256 |
|---|---:|---:|---|
| src/mcp/mod.rs | 3632 | 3657 | ca62a6ecc73bc99a6a93de41ddb17103f0c14922203db412adf0f6e34c6f0860 |
| src/mcp/server.rs | 193868 | 194001 | 1b8327ea6590137697188e969d92987d95fb1141c8a3eb5a7c0833b38407693d |

原 ledger SHA-256 为 `5b735a068f6a1ebd1d128838d53b211ebdb9cdf64bdbc7bf7d6685afc2df73c7`；测试后的完整候选为 `1dd83616b43dfe72d10b7f12ca84a6ccfad2d8c0e87eb1036d11728d26cc0435`，776,022 字节。逐字段差异与最小 patch 保存在本目录的 diagnosis_v1 和 qualification_v1。

原脚本 `runtime_inventory` 对所有映射源码和测试的全文字节建立 SHA 绑定，并把 `src/mcp/server.rs` 纳入集合。F64 注册及工具说明修改了上述两个源文件，原 ledger 的当前源码投影因此过期。没有通过缩小映射集合、跳过校验或修改 checker 来消除差异。

## 原始观察与资格结论保持

候选由仓库已有的 `assemble_ledger` 生成，原 immutable catalog snapshot SHA 仍为 `1997c90ca7c68bbaa89803b2c9b57299df8418b3212a97da0a2c2058e99e2815`。全部非 runtime 字段及全部 runtime 接口字段逐值不变；229 个工具、18 个 family、37 个 native interface、0 个 qualified tool、229 个 open tool 保持原值。

20 个原 capture 文件逐 SHA 保持，包括原 ENVIRONMENT、过程回执、stdout/stderr 和 SOURCE_MANIFEST；没有重做或重写历史发现。375 个素材化输入也重新核对。当前源码投影刷新不使历史源提交、原实验或旧部署获得新资格，原始外部参考的身份仍标为 **NOT_REVERIFIED**，parity gate 仍为 **OPEN**。

## 实际执行

| 检查 | 观察结果 |
|---|---|
| 原始准确 head 的 check-mapping | 退出 2；复现 stored ledger 与当前 source projection 不一致 |
| 应用 5 字段候选后的同一 check-mapping | PASS，退出 0 |
| 原 ledger 回归测试 | 29 / 29 通过，0 skip |
| 原 capture 回归测试 | 9 / 9 通过，0 skip |
| 原 capture 完整性校验 | PASS，provider_parity_established=false |
| 同一 check-mapping 加 --require-parity | 预期拒绝，退出 3，229 open / 0 qualified |

使用 ROG 既有 Python 3.12.3。诊断作业 `1a2c9cdb2fd-13a23-282` 与资格检查作业 `1a2c9cf42d5-13a23-2a2` 均由正常 durable process owner 执行，exit 0、审计和完整持久 stdout 已确认；后者总 wall time 为 0.4528 秒。所有独立命令的原始 stdout/stderr、退出码、时间与哈希均已保留，失败的 Git CLI 参数准备步骤也单列保留。没有新云分配或新模型运行。

## 复现已修复的检查

在本修复的仓库目录运行原有命令：

```bash
python3 -B scripts/rea_compatibility_ledger.py check-mapping \
  --environment docs/qualification/rea-original-discovery-20261225/ENVIRONMENT.json \
  --ledger docs/qualification/rea-original-discovery-20261225/LEDGER.json
python3 -B tests/rea_compatibility_ledger_tests.py -v
python3 -B docs/qualification/rea-original-discovery-20261225/check_capture_tests.py
python3 -B docs/qualification/rea-original-discovery-20261225/check_capture.py
```

严格 parity 模式仍必须因未闭合的工具行为证明返回非零。源映射通过不等于功能等价、端到端模型质量改进或已安装服务通过资格验证。
