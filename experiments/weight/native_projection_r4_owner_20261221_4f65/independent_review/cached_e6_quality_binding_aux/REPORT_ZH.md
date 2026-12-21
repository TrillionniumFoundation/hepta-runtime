# e6 缓存质量绑定独立辅助核验

唯一 metadata 检查通过，原 fixed177 拒绝保留。`check_cached_e6.py` 的 `check(input_root)` 仅读取 18 个固定文件、解析 15 个 metadata JSON；gzip 模型与 Q 参数只做 SHA，不解压模型、不重算范数、forward、Actor、DP 或原生调用。

原 parent 绑定的 envelope `45ae2197…` 指向执行协议 `436e4600…`（10,731 B）。开始发现的 `b1eca0e5…` 为 10,732 B，不能以它直接声称原执行字节绑定。随后由另一代理从原路径只读取回真正 `436e…`。两个原件的 JSON 值完全相同，唯一原字差异是 b1ec 多一个末尾空行，已保留 `HISTORICAL_PROTOCOL_RAW.diff`。没有修改原协议来伪造原件身份。

现已逐项连通 terminal→parent→envelope→真实执行协议→全部 9 项候选输入，及 parent→RESULT。三处完整 e6 gzip SHA 为 `e6e85fcf…`，原 46,686 门与原 49 谓词仍通过；fixed177 对 reference_r3 的 roots/states nondecreasing 两项均为 false。复用此负结果只能作缓存拒绝，不能称为一次新质量评估。

原 R3 被恢复仅表示恢复事务前整件：已保存 endpoint 记录仍含它的两个原 active 失败；本辅助没有重新授予其旧门资格。范围继续为已曝光 177 世界、两种冻结 law，provider attestation=false，非候选自有 law，0 新部署准入。

唯一 key：`wsp4f65-cached-e6-quality-binding-aux-20261221-v1`。检查末尾前完整 Python 进程 CPU 0.068737209 秒，检查主段 wall 0.024291862 秒；最终 JSON 写入/工具返回不在该快照内。RESULT SHA `b7dd36e4d374de8434bcd35410ab2b4160c8090a00d3554c55dc2c3decb56c51`。调用者再次复用 checker 应另记 metadata 成本，不应称为独立新科学结果。

本目录由原生 owner 实验统一原字归档，不重复上传 Library。输入原件由 `native_projection_r4_owner_preparation/inputs` 持续保留，辅助目录保存固定输入 SHA、协议、源码、唯一 CLAIM、RESULT、原工具回执和原字差异。
