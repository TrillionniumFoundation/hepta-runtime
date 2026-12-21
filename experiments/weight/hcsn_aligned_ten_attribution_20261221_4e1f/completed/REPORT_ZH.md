# HCSN 通道排列后的十组移植：实际完成，质量仍未恢复

## 结论

唯一 R2 事件已在原 desktop 环境实际编译并完成。对齐后的完整 teacher 通过功能门，正确数仍为 1357/1495；新增五个 add-one 和五个 leave-one 全部完成，**五个 add 均低于 raw 的 1135，五个 leave 均低于 teacher 的 1357，quality_admission=false**。

这使诊断更具体：原七组移植失败不能完全归结为本次 576 个允许排列中可消除的通道置换。它不证明所有重参数化无用，也不证明某个组独立造成全部失败。本批只使用已经暴露的 1495 条 development，0 official test，不改变固定 14 臂名单，不新增训练或选择排列。

## 事前依据与唯一修改

已有 raw／anchor 具有同一 HCSNQ001 布局与原解析算子，但经过两条训练路径，共同适配和坐标差异都可能导致跨模型移植失效。前一事件在两层各 4 单元的固定 4!×4!=576 个排列上，以归一化权重距离唯一选中下层 P=(0,1,2,3)、上层 Q=(0,1,3,2)。没有标签或 forward 参与该选择。

本事件使用其已经冻结的完整 1526 字节 teacher 文件，SHA256 cb17a50eafffad41c2d691807d0d231c18ba6d5045ca8d8ca18cab7d4623f1be。先资格完整排列 teacher，再只评价受上层交换影响的 cell_bias、gain_logits、links、initial、readout 五组的 add／leave；input、output offset 没有重复干预。readout 是 80 个权重，不含 10 个 output offset。

10 份组合文件在 forward 前创建，实际 hybrid forward 全部在 teacher 功能门通过后执行。R1 已保存但因新文件许可注释要求在执行前被 R2 替代；R2 仅增加 594 字节标准注释，原运算、输入、阈值、预算均未改。R1 编译和科学次数为 0，R2 实际一次编译、一次科学运行。

## Teacher 功能资格

| 检查 | 实际结果 |
| --- | ---: |
| 输入行／新增 teacher forward | 1495／1495 |
| feature 映射 | [0,1,3,2,4,5,7,6] |
| feature 词比较／不一致 | 11960／0 |
| 预定 64eps logit 门／违反 | 14950／0 |
| 最大 logit 绝对误差 | 1.7763568394002505e−14 |
| 最大 error/bound | 0.012626304652285647 |
| argmax 改变 | 0 |
| 正确数 | 1357 |

逐步完整 cell states 在原缓存中不存在。这里真实验证的是保存 feature 的逐词映射及固定 logit 容差，完整动态对称性来自原代码的归纳关系，不能称重新核验了未保存的全轨迹。浮点输出求和次序改变后也不要求 logit 全部逐词相同。

## 全部 11 臂结果

| 臂 | 正确／1495 | CE | 同一原未对齐干预正确数 | 差值 |
| --- | ---: | ---: | ---: | ---: |
| aligned teacher | 1357 | 0.2814154164 | 1357 | 0 |
| add cell_bias | 933 | 1.1225893106 | 897 | +36 |
| add gain_logits | 1126 | 0.8853716330 | 1104 | +22 |
| add links | 333 | 3.2693311422 | 461 | −128 |
| add initial | 619 | 1.9948885873 | 295 | +324 |
| add readout | 137 | 65.8240539080 | 239 | −102 |
| leave cell_bias | 263 | 26.8886581559 | 143 | +120 |
| leave gain_logits | 993 | 1.5048172125 | 738 | +255 |
| leave links | 165 | 56.6772749226 | 206 | −41 |
| leave initial | 447 | 19.5267734905 | 443 | +4 |
| leave readout | 156 | 31.9282406267 | 156 | 0 |

原 raw 的 1135／CE0.8831986418、完整 anchor 的 1357／CE0.2814154164，以及十个原未对齐组，全部从固定旧结果复用。缓存评分重新核对不计为新增 forward。

排列改善了部分干预、恶化了另外一些。所有结果和混淆矩阵保留，没有只选 improved 组。add 与 leave 的端点差和 context gap 只是固定双向干预描述，不是完整 factorial、Shapley 或独立因果贡献；不能把 49335 次 pair-row 比较当作 49335 个独立样本。

## 实际调用与成本

| 项目 | 本事件实测 |
| --- | ---: |
| 新完整 forward | 16445 |
| law steps | 1315600 |
| cell updates | 10524800 |
| 缓存评分行／缓存模型 forward | 17940／0 |
| head-only feature 词核对／不一致 | 23920／0 |
| pair-row 比较 | 49335 |
| 模型 decode／encode | 11／11 |
| 训练／优化器／RNG／排列搜索 | 全部 0 |
| official test／新 holdout | 0／否 |

命令级记录：

| 命令 | child CPU秒 | wall秒 |
| --- | ---: | ---: |
| 固定 rustc 版本读取 | 0.014320 | 0.459826 |
| 唯一 build | 1.803846 | 2.894361 |
| 唯一 attribution | 10.328780 | 10.647113 |

Owner CPU0.409887549 秒，加已回收 children CPU12.146946 秒，合计 **12.556833549 秒**；owner wall **14.578333438839763 秒**。子进程峰 RSS159866880字节。固定 CPU、目录、共享空闲和 wall 四个终态接受门全部通过。

外层 wrapper CPU0.058346777 秒、archive 前 wall14.7484787032 秒是包含 owner 的嵌套观测，不能再与 owner wall 相加；它也不包含随后 archive 压缩／本地收集。原构建 stderr2684字节警告保留，科学 stderr0。

## 身份、归档和失败保留

原 h job 为 1a297600b1f-d253-2adb，唯一返回 succeeded／exit0，output_complete=true、output_durable=true。原5源码和24事件输入／2host身份在 owner 末尾全部一致。编译产物4484096字节，SHA256 24c2f2f371607f43e4951379036afb9e47e7bf7c7d257e76abb08e2b63b8efbe。这里只归档，不再调用它。

完整原 ZIP：
- 6710045 字节，84 成员；
- SHA256 8d1e2e12f628c0fef0494c779c35a56c30a831e04ffe515883f0f9ffddfa339f；
- 84 CRC 全通过，原 payload manifest81条、prepared39条、final45条、source5条全部逐SHA通过；
- 46个原 prelaunch 成员与本地原预包逐字一致；
- 四份先行回收终态与原完整 ZIP 字节相同。

只读补传发生过 SSH connection closed，原失败保留。为减少重复传输，恢复使用已保留的原成员、ZIP元数据和同版本远端字节范围；**最终必须且已经满足完整原 ZIP 的相同 SHA**，才称逐字恢复。恢复不重算模型或科学数值，未将生成的新报告当作原始回执。

[Hepta_HCSN_Aligned_Ten_Attribution_Completed_20261221_R2.private.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-862bf68a51fc8191abd1cab13e5eaa2f_8da960a3c0b48191a74898256d846263&account_id=personal) 保存原输入、候选、逐行输出、ELF及失败／终态。公开只发布原聚合 RESULT、teacher资格、worker终态、owner投影、汇总、源／文件身份和本说明；私有参数及逐行数组不公开。

## 对后续研究的含义

此次结果支持继续核对 anchored 的动态 anchor 项及完整表示共同适配，但不授权在已曝光 test 上选择新的补偿。原七组、排列诊断、aligned 十组各自固定事件身份。合理的下一步应有新的具体假设与独立接受标准，不因本次多数阴性而换排列、换组或追加预算掩盖结果。

原冻结源码：[433d2b707a556a5a60fe0aec8ffda3020624abd3](https://github.com/TrillionniumFoundation/hepta-runtime/tree/433d2b707a556a5a60fe0aec8ffda3020624abd3/experiments/weight/hcsn_aligned_ten_attribution_20261221_4e1f)。
原七组：[f80cc3456f169f778ae45bdce06927bd931b7ae3](https://github.com/TrillionniumFoundation/hepta-runtime/tree/f80cc3456f169f778ae45bdce06927bd931b7ae3/experiments/weight/hcsn_seven_group_attribution_20261221_4e1f)。

