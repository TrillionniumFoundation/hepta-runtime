# PRICE 标签与行序合同独立审计

本目录保存对原 512 条已曝光 PRICE 数据及已保存 72 行捕获的只读审计。没有新增 encoder、模型 forward、拟合或交易调用。

- 七类 marker 顺序、收益符号、缩放与 300 秒主 horizon 在已核范围内一致。
- 512 行标签分布与旧 32 行平衡程度不同；旧 raw 命中 1/32 与原 train-only 校准 9/32 必须分开。
- 152/512 未来端点能从其他已保存历史报价独立核对；其余 360 行没有独立端点重建，不能扩大结论。
- 7 个 marker 由共享 `scorer.3` 一行打分，不是七行分类权重。

完整依据、限制与复现入口见 [PRICE_LABEL_CONTRACT_REPORT_ZH.md](PRICE_LABEL_CONTRACT_REPORT_ZH.md)。`audit_saved_price_contract.py` 只消费原存储值与源码，不运行模型。

Library 报告和私有完整复核输入的文件身份见 [ARCHIVE_INDEX_PUBLIC.json](ARCHIVE_INDEX_PUBLIC.json)。公开材料不包含私有数据行、权重或设备原始回执。
