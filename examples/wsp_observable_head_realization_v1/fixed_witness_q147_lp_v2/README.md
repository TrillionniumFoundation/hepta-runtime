# 固定 witness 的单次 Q147 LP：源码冻结准备

当前0新H数组读取、碰撞、LP、候选编码、模型前向。仅读已完成capture的RESULTS/OUTPUT_MANIFEST元数据，绑定64原cache文件。根节点统一审阅、发布和GO；本包不派发、不更新ref。

目标固定iid_00/state245 REPAIR3→WAIT1，其他15065标签=A。源码选择一个uniform signed max-min LP，完整原m/H证书；不是前包strict-only-t接口，也不是重新训练或搜索159个目标。

入口run_once.py：输入身份 → 同H充分阻断扫描 → 原精确行 → 单30秒HiGHS提案 → 原RHS两半径弱对偶 → 至多一次编码/实际delta/全部标签和uniform门。0完整Actor、DP、QP、训练、truth图生成、HIA调用。最终accepted永远false，成功只为FULL_FORWARD_PENDING。

关键文件：
- retained_cache.py：只读取已经通过词门的local H，原模型A和原数据不变。
- geometry.py：合法Q的48项Fraction点积后加bias；fixed terminal原词；全标签/first-index与uniform分开。
- highs_adapter_v2.py：逐字复用旧封存adapter；model/options readback与全局h.run计数。
- lp_proposal.py：最多一次LP；小系数删除和RHS最近词只属于数值提案，不冒充原问题。
- certificate.py：原H/m从零重建q/r/L1，实际半径下U<0才给reference real closed-label排除；不是全F64排除。
- physical_words.py：一次F64词加法、canonical/gzip往返、actual delta、B49及非Q全字段保护。
- CERTIFICATE_PROTOCOL.md：独立核验步骤，不依赖生产者函数作证。
- FUTURE_FORWARD_PROTOCOL.json：后续同local M完整前向的独立预算/门，本次不执行。

资源1CPU、1GiB AS、CPU120（科学soft110留收尾）、inner150/outer180，磁盘≥256MiB。最坏75330×148，7457670 sparse entries；单CSC约85MiB，多份并存不能保证512MiB。Fraction parent/candidate乘积各至多2169504，仅合法Q实际会更少；dual≤1024支持/100352个H乘积。实际计数必须由未来回执给出。

无误差e时，reference affine不可行不能推广到原NumPy F64程序。实际候选最终必须在捕获local M做完整H/representation/B/terminal词、全action表及sigma验收；LP数值提案异机需根节点事前改封profile/path，不自动切换/重试。

失败保留原A和全部部分证据，0参数或目标重选。旧new32已经暴露，不称新留出；单类正见证不改写此前泛化负结果。Runtime Rust/native构建及CI未运行，本包不作该类通过声明。
