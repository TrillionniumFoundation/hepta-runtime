# 原始质量 Bellman 行验证器：36 项实际资格

唯一冻结 native 功能门已实际完成：36/36 用例按合同通过，其中15数学条件成立、5数学条件拒绝、16预写入拒绝。完整 output/workspace 与独立大整数参考同字，169原件3,191,071 B回读通过，原生ELF75,904 B，SHA-256 b4583ade25928955507dbbc588dc8e0eb2770d335ba153530d9c91fbf50b4d6a。

详情见 QUALIFICATION_REPORT_ZH.md。完整私有证据含源码/编译器/所有输入、参考、真实输出、外层工具原终态和审阅，Library身份见 ACTUAL_LIBRARY_RETENTION.json。该ZIP为537,810 B，SHA-256 9fa0c6baaadb1f96fc5b9b2f681eeb34c769490a12201224e4d2108d1ff3a5a1。

新driver及冻结协议在 preparation/；实现源码原字已发布于 runtime commit abf2408260c83bef3dbb6469f6598fce55d69185，目录 experiments/weight/hia_rawmass_bellman_source_20261220_v1/。本提交保存实际资格，不重跑旧finite-DAG32，不修改生产路由。

这只是固定合成 raw-mass/F64势函数行算术资格；原177世界Fraction、真实source、NDU、模型质量与生产标志保持false。终端奖励的真实F64来源和完整保存值势函数桥另行绑定，不从digest或本次有限用例自动获得通过。
