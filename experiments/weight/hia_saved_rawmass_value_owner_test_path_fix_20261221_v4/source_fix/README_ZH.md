# 方向性 consumer 的实际构建失败与最小测试路径修复

V4 的唯一 no-run 构建失败，Cargo 101，新增测试/原生补丁/模型/DP 均 0。错误是新增测试以错误模块路径引用元数据资格函数；不是方向性生产判定或数学结果的失败。完整原始 stdout、stderr、终态和源码前后验证已保存在 Library，V4 的 cgroup CPU 77.919016 秒完整保留。

本次最小源修复把该调用改为 `super::rawmass_value::qualify_directional_residual_counts()?`。`rawmass_value` 与 `tests` 是已冻结 owner 源中的同级子模块，资格函数为 `pub(super)`。完整测试源只改一行，22 个固定元数据用例与五补丁计划不变。生产 consumer 和 12 源 implementation `9573c412241ad341b166d24a754659de182bcd1bbcbedba56a6bd9a10309e27a` 均保持原字。

新 V5 构建只复制已有 723 源闭包并覆盖此测试文件，固定原 600 秒 driver / 650 秒外层与一次 Cargo no-run。根节点已按冻结请求唯一启动 desktop job `1a29782fced-d253-2c5b`；本提交保留的首次观察为 running，终态须由后继实际证据给出。准备文件中的零执行标志是冻结时状态，不能据准备或运行中状态声称构建成功或五补丁已运行。

此前 V2 功能实际已有一 forward、一 inverse，完整 R3 恢复；其拒绝原因是 upper 图符号被旧 consumer 误判，形成 UNKNOWN 证据，并非成功消费六个严格负值界。新方向修复要分别验证已知负值、UNKNOWN 和 inverse 未完成三条路径。旧两次补丁继续计费，未来五次实际通过才可报告累计七次。

`functional_source_v3` 为待新实际 ELF 绑定的 source-only 后继。新增父级只读核对完整 22 个报告输入类型和实际接受/拒绝输出；日志中的六个 intent 与五个 returned 仍由独立 journal 全文核验。当前 live MCP 的 F64 profile 可用性仍未确认；研究 ELF、本地 typed-owner 资格和生产安装范围分别报告。
