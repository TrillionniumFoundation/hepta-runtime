# HIA WSP 组件整合

本提交把两条已经独立执行和发布的功能线合入同一研究分支，保留其真实父提交和全部原件身份。

- [完整 subject MCP 回读](../complete_subject_mcp_20261221/README.md)：实际非 test 二进制，五个工具请求。
- [原生 F32 盒规划器](../hia_f32_box_project_20261221_v1/README.md)：39次真实调用、1183坐标及36项拒绝；独立逐字核验。
- [规划到失败恢复](../f32box_owner_bridge_20261221_4f65/REPORT_ZH.md)：一个合成候选经实际HIA写入、完整回读、效用拒绝和原字节恢复。
- [Rust 必要门接续](../complete_subject_mcp_20261221/required_gate_continuation/README_ZH.md)：保留原取消和分类失败，续验结果按真实终态追加。

整合仅新增99件原已发布实验文件及本索引，没有改动生产或测试Rust源码，也没有再次运行原生、模型或训练任务。规划的最近性只针对已给定连续候选的F32盒；独立R4和真实模型价值仍分别验收。此次合成恢复不构成真实HeptaTrader的质量或生产准入。
