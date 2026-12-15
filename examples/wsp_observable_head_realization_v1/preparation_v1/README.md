# 固定可观测见证的 Q147 实现准备

本包只完成源码/输入/依赖准备。当前0新forward、H、solver、checkpoint decode、参数修改、DP、native或H请求；没有执行许可，也没有Git ref修改。

## 已交付能力

- actor_tap.py：从三个逐字固定vendor文件提取原Actor和两个public_features；在原tanh值上插入一次别名，保持原w2乘法和独立bias加法，不补算第二遍隐藏层。
- run_capture.py + capture_io.py：未来一次本地15066状态A完整前向，96个原输入角色先全SHA验收，再逐词复验全部scores/actions/Belief/logit和32个有序mass-bank哈希。全部通过才产出可用于下阶段的H49 cache资格；任何失败保持0权重候选。
- head_geometry.py：147坐标映射、实际编码delta/非Q/B49门、精确first-index约束和原RHS弱对偶接口。无LP/QP调用，无参数写入。未来solver controller尚未作为此包的执行入口冻结。
- MATH.zh-CN.md：可观测策略见证与共享头可分性之间的缺口、实数与机器证书边界、为何捕获本地H不能宣称旧ROG H相同。

## 输入与路径

CAPTURE_PLAN.json固定所有本地路径、唯一输出及计数。INPUT_PINS.json绑定原26,181,794字节ZIP及96件选中成员/公共文件；64个私有成员为32 INPUTS+32 FORWARD，公共32份world摘要。其余128个私有成员不解压。INPUTS在JSON解码时包含原两law图对象，源码立即丢弃raw字段，诚实计作64个原图JSON对象已解析，0图重建/概率运算/DP。

A只用固定gzip及完整canonical双SHA。目标只用原iid_00/245一成员私有见证，不重选159个可选类。新32已暴露。

三个原vendor源码没有复制到公共包；SOURCE_PROVENANCE.json提供原private-ci commit/path/blob及一个private heptatrader字节carrier。恢复这三个原文件到计划的private_vendor目录即可，不必取回整棵研究目录，也不加载truth_transitions.npz。

当前运行环境会重连；本轮没有再次探测输入现存性。根节点在未来准入时必须恢复精确原字节，不能重建图或生成替代checkpoint。原ZIP完整52批Git分块已由根节点持久挂树，可复原原件。

## 预算与状态

捕获提案：1 CPU、512MiB AS、60 CPU秒、90秒内层、100秒外层硬上限；磁盘准入至少256MiB；最多15066次A.predict、32 Actor构造、约5.91MB H词及0.12MB固定标签索引；0候选/LP/DP/梯度。

SOURCE_SEAL.json封源。REQUEST_TEMPLATE.json不是已派发请求；根节点审核后须绑定可用的外层硬timeout并明确GO，不能用工具等待时限假称进程硬限。下一阶段Q147求解须另冻结cache输入、单次求解预算与具体标签/机器门，不能从准备状态推断获准执行。

## 身份与限定

本地NumPy核心及BLAS文件SHA与旧记录一致，但Python ELF/glibc不同。新增capture只证明本次local H及完整baseline观测相等；H原本未保存，禁止声称跨平台H身份或生产可部署。同local profile完整候选forward仍不可省略。

Runtime AGENTS的Rust/ssh dev构建与CI要求没有被绕开；本任务未构建/修改Rust，没有把Python静态源准备称为Runtime CI通过。源和报告由root统一发布，不执行git add/commit/ref更新。
