# 新32 LP/PG 公共原件已跨端保全

从原 ROG 归档的固定版本读取 7 个无缺口 chunk，总计 413812 B。根端重新核对每块 SHA、whole SHA 2784d2b969468ae5a9012d1a4bc4b523fb68f2bbc68fa7c54edf2fa246162434，并解压核对全部 72 个原文件，共 2787307 B。二进制 Git blob 23233ab098c90c584fd408a6fd895ad9d6dd913e 与本地按 Git blob 规则计算的 SHA 一致。

恢复步骤只处理字节和归档成员，没有解析模型或数值数组，没有重跑 LP、PG、前向、DP、occupancy、风险或 native。最终 root byte verification wall 0.058168912 秒，不含网络时间。

第一次根端成员核验因把 MANIFEST.json 写成 OUTPUT_MANIFEST.json 而停止；该次已通过 whole archive SHA。已保留源和失败输出，修正名称后在新的 create-only 输出目录完成核验，没有覆盖或删除失败记录。

本提交闭合公共原档跨端保全。4633672 B 私有 tar.xz 正继续按原版本收回，不能将公共成功记作私有归档也已完整恢复。
