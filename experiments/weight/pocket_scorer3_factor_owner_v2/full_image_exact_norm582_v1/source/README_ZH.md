# 原始完整 F32 图像的 582 次精确 HIA 范数资格（源码稿）

本包把已成功的 norm90 r4 页核与合并核，接到一个已保存 Pocket scorer3 A 候选的完整原始预算域。它是新的隔离研究范围；目前只有源码、stdlib AST 检查和来源核对，尚无新范数调用、SDK 实例、VM、编译或 native 执行。

检查对象是三个完整有效矩阵，共 591104 个 F32 字，而不是 591104 个可编辑 LoRA 因子。原 parent、base、bias 和其他五个因子仍按成功 SDK4/10 的原实际输入绑定；只安装已经保存的 DIRECT_RIDGE 或 BP_FIXED_BRIER 一个候选 A。选择由新 config 在执行前固定，没有训练、搜索或新验证集。

一次原 norm_report 调用的三个 full_effective_weight 返回值被观察并原字保存。观察器不替换方法、不另算 matmul，也不调用 forward。私有 A 地址、六因子、base/bias、parent 均先精确恢复，之后才做 HIA 数值检查。原预算门拒绝时，后续所有 SDK/整数参考/原生步骤都被阻断。

通过原门时，六张完整图像沿原 SDK 正常 path API 捕获；在 r4 原 store 的同一真实 code generation 上新获取两个 lease。578 页、三层 merge、一次 global merge 共 582 个真实调用，全部与独立 Python 整数参考逐字比较。任何一个精确门拒绝仍完成全部结果、释放两 lease 并返回拒绝；不重新选候选。

## 入口与顺序

1. Root 先物化本源码，核原 492 compiler 文件、198 resource 清单和原 426B marker；这些原件不变。
2. 独立审查者出具绑定本 SOURCE_FREEZE.json 的 source-review；Root 另签新 run-config/admission。模板始终为 false。
3. 唯一外层入口 source/fullnorm_supervisor.py --phase full_image。它创建新 owner namespace，启动一个 worker，覆盖全部源读、Torch 导入、捕获、582 调用、存储关闭、证据复制及最终 fsync。
4. 外部 provider 的真实 exit 0、成功 outer、worker receipt、输入后检和全部计数合取，才构成一次完成。单独看到 RESULT 文件不能推断成功。
5. 后续保存数据审查与公开投影另做；所有真实 SQL、lease/capability URI、SDK journal 和图像原件只进私有存储。

## 文件导航

- PROOF_ZH.md：同图像、有限 F32 整数域、位宽、阈值、覆盖和信任边界。
- PROTOCOL_ZH.md / CONTRACT.json：完整新范围、账目和失败语义。
- source/fullnorm_boundary.py：原环境/输入/资格/SQL 身份与原 SDK 新实例接线。
- source/image_capture.py：原 norm 的同次有效矩阵捕获与私有精确恢复。
- source/native_pages.py：正式 path API、新 lease、全部 582 原生/整数对照。
- source/sql_custody.py：旧 SQL 逻辑行保存、新行限制和关闭后的完整私有原字保全。
- source/fullnorm_worker.py / fullnorm_supervisor.py：单次流程与外层资源控制。
- source/norm90_common.py / bound_open_guard.py：原 r4 成功来源，逐字保留。
- CONFIG_TEMPLATES.json：不能直接运行的 false 许可模板。
- SOURCE_BINDINGS.json：原 compiler/runtime、完整原参数输入及真实 r4 资格身份。

已成功 r4 的 180 VM、180 native、4 compile、90 固定案例是前置证据。它不证明所有机器输入的 refinement；本新范围还需对本次完整图像的全部原生输出进行独立精确比较。当前包也没有把旧 10 个参数事务与新 582 个预算调用冒充同一个已执行事务。

Root 保留科学派发和 Git ref 所有权。本包只交 immutable tree。
