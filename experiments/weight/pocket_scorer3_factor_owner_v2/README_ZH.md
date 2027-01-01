# Pocket Scorer3 原生权重事务与完整范数

更新：2027-01-01 16:11 America/New_York（21:11 UTC）。

**实际完成：**原 10 项有限参数事务、固定 90 病例的 VM/native 资格、完整同图像 591,104 对权重的 582 项 native 范数检查，以及保存结果的独立复核。原失败与 UNKNOWN 历史保持不变。各实验域分别计数。新增 v3 已实际完成同一 owner 内 768 字安装/恢复与 582 范数门的联合 587 项事务，生产采用仍为 0。

新增 R25：固定 NDU u512 条件算术核完成 18 VM / 18 native，完整输入/输出身份通过独立 Fraction 参考。两个验证角色使用同一 ELF；模型质量和实际 NDU 收益仍待单独建立。587 与 NDU 完整原包在 ROG 保全且远端整包 SHA 已核；本地执行器离线使两份 Library 交付待完成。

新增 R26：联合 587 原结果的独立保存字节审计通过。审计重新解码 1,182,208 个 F32 词、591,104 对完整权重，逐字核对 582 个完整范数输出、5 个参数操作、768 个正向及 768 个逆向编辑、四个租约及六份保存 SQL。原生事务未重跑。原 587 / NDU 完整 ZIP 已在工作区恢复后完成新的 Library 保管；旧失联 receiver 的 UNKNOWN 历史保留。新的独立审计完整原件 ZIP 为 1,141,642 B，入库另行进行。

## 当前入口

| 材料 | 路径 |
|---|---|
| 联合 587 新独立保存字节审计 | [owner587_saved_audit_v1](owner587_saved_audit_v1/README_ZH.md) |
| NDU u512 源、独审及实际原生结果 | [source](ndu_u512_v1/source)；[review](ndu_u512_v1/independent_review)；[actual](ndu_u512_v1/actual/README_ZH.md) |
| 新完整归档的准确传输状态 | [archive_transfer_R25](archive_transfer_R25) |
| 联合 587 项原生操作实际结果 | [joined587_v3/actual](joined587_v3/actual/README_ZH.md) |
| v3 完整冻结源码与独审 | [source](joined587_v3/source)；[source_review](joined587_v3/source_review) |
| v3 保全导出源码 | [custody_exporter](joined587_v3/custody_exporter) |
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

研究与质量对照见 [hepta-private-ci 0d4efad4](https://github.com/TrillionniumFoundation/hepta-private-ci/commit/0d4efad44f374389c85fc7a1233e86a1bc2a6303)。

完整独审私包已完成 Library 保管：12,441,745 B，SHA256 `d835bb854f8153f71ee4454e16fb8575b339a71723faf2f5f9da2cc27c17f7c7`。Root 对恢复到本地的整包再次核对 SHA；没有重跑原科学或独审。详见 [CUSTODY_COMPLETE.json](full_image_exact_norm582_v1/CUSTODY_COMPLETE.json)。v3 target-word 与同次 image join 已另行实际完成 587 次 native，新增私包 13,671,012 B；其完整原包已入 Library，独立保存件数值审计实际通过；新审计原件包的保管单独记录。
