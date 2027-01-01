# Future exact dyadic norm：90 固定用例 SDK 资格 r4

当前状态：SOURCE_ONLY，r4 的 H/SDK/subject Core/VM/native 执行均为 0。Root 独占未来 metadata/qualification 派发。r2 与 r3 的整体失败保持；r3 已确认 page 66 VM + 66 native，不能因下一版成功改写失败状态。

本版修复 merge workload 超过 inline 65,536 字符的问题，使用原 329f 正式 path artifact。两 workload canonical 文件、两 assembly 及原 90 oracle 都冻结；只改变传输与可信源下的窄 fd audit 适配。metadata 先做 2 次正常文件捕获，0 context/candidate/compile/VM/native/lease。完整说明见 [PATCH_R4_ZH.md](PATCH_R4_ZH.md)、[PROTOCOL_ZH.md](PROTOCOL_ZH.md)、[ARTIFACT_PATH_PATCH.json](ARTIFACT_PATH_PATCH.json)。

新成功计划 180 VM/180 native；与旧 r3 累计的计划是各 246，唯一 fixture 仍为 90。原 norm_report 与新增 exact gate 取交集，仅供未来研究准入。不会执行旧 4/10 或后续 582，不读取 Pocket 数组，不证明端到端收益或全域机器精化。

历史及原官方源码副本在 history/、review_sources/；运行时依然使用已固定的 492 SDK 原件。完整文件清单和 SHA 见 SOURCE_FREEZE.json 与 DELIVERY_MANIFEST.json。
