# 完整证据归档发布完成

四个原始实验 ZIP 已在 `8f53210f32e5109ce3b66a1eb49ccefeb6af1bf0` 发布并由 GitHub connector 核对路径、Git blob SHA 和字节数，合计 23,816,787 字节。原报告中的传输未完成状态是此前时间点的记录，保留不改；本回执补充最终完成状态。

v1 因磁盘不足未提交；v2 已构造同一 immutable commit，但 512 MiB 地址空间限制使现有 Go Git credential helper 无法预留运行时虚拟地址。后续独立发布请求仅推送已经构建的固定 commit，采用 2 GiB 地址空间上限并正常使用原有认证配置，先核对 remote parent，非强制推送，再核对 remote ref。没有重新运行实验、重建模型或改动选择结果。此前失败回执保留。

九 case 是已公开的固定历史 checkpoint 和测试集复现；47 个已选择的模型文件及九份保存 logits 均在原 archive 中。归档完成不增加独立样本、不产生新测试集，也不等于重新执行了 LLM 编辑过程。
