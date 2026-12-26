# 固定历史环境文档后继：保留证据边界的 CI 修复

## 已完成的修改

`public_evidence_state.py` 原先要求当前文档与 2026-12-24 固定公开版本的 Git blob 完全相同。当前 REA 环境文档已经采用 `hepta.rea.compatibility-environment.derived.v2`，其附加来源字段由既有 `rea_environment_provenance.py` 验证。两项契约未连接，导致真实 CI 在该路径报 `current public derivative differs`。

新代码只为 `docs/rea-native/compatibility/REA_6_8_0_ENVIRONMENT.json` 接入已有后继验证器。必须同时符合原 `100644` 模式、固定旧公开 blob、固定 v2 schema，以及现有验证器的完整原 Git 对象、提交父关系、路径、七份原 stdout 身份、probe 源码、19 个明确字符串替换和全部剩余字段投影检查。未知路径、未知公开基底、任意后继 schema 或内容修改仍拒绝。原 ledger/provenance 源码未修改。

返回值分别列出旧公开 blob、当前 blob/SHA256 和历史投影核验结果。`qualification_imported`、`original_execution_replayed`、native/MCP 资格和生产启用均不提升。`--require-original-replay` 仍返回 2；保留原件的调用者仍须提交准确的原始 blob。

工作流新增既有 `fetch-source` 的明确调用，用仅有仓库读取权限的 GitHub token 获取两个固定历史提交；校验过程本身仍离线。新增测试文件纳入路径触发与测试命令。没有改写历史原件、伪造 stdout、取消检验或重跑旧执行。

## 一次离线核验

冻结 `PROTOCOL_Q1.json` 后，于 2026-12-26 15:50:35 UTC 启动一次离线资格。原 21 项公开文档测试和新增 11 项后继测试共 **32/32 通过**，正常退出，全部五份被测源码执行前后相同。整个子进程 CPU 3.180563 秒、wall 3.142534313 秒、峰值 RSS 23,696 KiB。

新增测试使用临时的真实 Git 对象和父子提交，只把固定历史契约替换为明确的合成夹具；实际对象、父关系、路径、投影、probe 和原 stdout 校验函数保持不变。覆盖合法后继、原件错误替代、原执行门继续拒绝、文档/契约篡改、模式变化、原对象缺失、probe 变化、错误公开基底、其他路径借用及重复字段/未知 schema。

此结果限定为离线消费者测试。没有获取或执行本地真实历史探针，没有运行 HIA、Core、native、Actor、世界或模型训练，也没有证明 GitHub 托管 CI 已通过。实际失败日志仍保存在 `runtime_ci_6b10060`；其余源码投影和原 Worker 执行权限问题分别处理。

被修改的基底是 `TrillionniumFoundation/hepta-runtime@e6f37f97cda3128b570f8b16fb1751b8ac732700`。完整差异、协议、输出及独立静审与本说明一并保留。
