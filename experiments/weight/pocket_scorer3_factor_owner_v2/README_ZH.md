# Pocket Scorer3 原生权重事务与完整范数

更新：2027-01-01T15:50:39Z。

**实际完成：**原 10 项有限参数事务、固定 90 病例的 VM/native 资格、完整同图像 591,104 对权重的 582 项 native 范数检查，以及保存结果的独立复核。原失败与 UNKNOWN 历史保持不变。各实验域分别计数；尚未把原 10 事务和 582 范数门组合成一次真实生产 owner。

## 当前入口

| 材料 | 路径 |
|---|---|
| 当前状态 | [CURRENT_STATUS.json](CURRENT_STATUS.json) |
| 完整 582 项实际结果 | [full_image_exact_norm582_v1/ACTUAL_REPORT_ZH.md](full_image_exact_norm582_v1/ACTUAL_REPORT_ZH.md) |
| 40 文件原始源码 | [full_image_exact_norm582_v1/source](full_image_exact_norm582_v1/source) |
| 源级独审 | [full_image_exact_norm582_v1/source_review](full_image_exact_norm582_v1/source_review) |
| 实际保存结果独审 | [full_image_exact_norm582_v1/independent_actual_review](full_image_exact_norm582_v1/independent_actual_review) |
| 固定 90 病例与全部失败历史 | [native_dyadic_norm90_r4](native_dyadic_norm90_r4) |
| 原 SDK 与有限参数事务 | [sdk_route_recovery_v4](sdk_route_recovery_v4) |
| 全文件身份 | [ARTIFACT_MANIFEST.json](ARTIFACT_MANIFEST.json) |

原 CPU norm_report 与额外整数门的合取通过；两个新 lease 全部释放，旧 SQL 行与旧 artifact 原字不变。模型 forward、训练、编译和 VM 在本次 582 范围内均为 0。精确门只处理一个已保存 DIRECT_RIDGE 候选的真实同次图像，不升级全 A 浮点前向域，也不推导模型或 NDU 收益。

当前新增公开材料仅为源码、身份、聚合与去除 capability / nonce 的回执。完整实际矩阵、SQL 和整数细节存入私有证据包。生产采用、live tensor patch 和订单均为 0。

研究与质量对照见 [hepta-private-ci 5adcddf7](https://github.com/TrillionniumFoundation/hepta-private-ci/commit/5adcddf7196430d5c3480a8863debe4ab08c276e)。

完整独审私包已完成 Library 保管：12,441,745 B，SHA256 `d835bb854f8153f71ee4454e16fb8575b339a71723faf2f5f9da2cc27c17f7c7`。Root 对恢复到本地的整包再次核对 SHA；没有重跑原科学或独审。详见 [CUSTODY_COMPLETE.json](full_image_exact_norm582_v1/CUSTODY_COMPLETE.json)。target-word lowering 与同次 image join 的后续接口已做源码审查，尚未进入这里的实际计数。
