# Critical-action与完整mask缓存：同根31批上界对照

源码已冻结，真实32世界搜索未派发。从原始R=1/16根盒开始，复用原139角色28,204,188字节、既有AXIS1下界及head-free64初始上界。不会加载原31批frontier/value证书或其缓存。目标与四个数学核不变。

新增critical_split.py用最多8行、16个严格/弱RN-even动作阈值，按局部mask收缩选cut；零评分回原numeric midpoint。action_mask_memo.py使用world/law完整namespace和全部状态mask bytes精确复用；每个hit仍完整非递归代入。search.py在64-case完成后提交，保持固定L和部分失败时的完整cover。

四核wordbox.py、bound_certificate.py、bounded_oracle.py、numeric_midpoint_branch.py逐字不变；authority/prepare和原角色映射也逐字不变。31批是上界更新，不是31个模型候选。新candidate、forward、H、native、solver、riskDP、seed均0。

## 新增纯资格实际

18/18新增边界/缓存资格本地一次PASS，0真实数据/DP/模型/H。预资格源码carrier及20个实际原件保全。81次合成RNE完成；82次intent中一次是规定的overflow拒绝。旧24/12没有重跑。这里只覆盖阈值、tie、signed-zero、缓存身份与co-optimal反例，不是实际31批通过。

## 唯一执行请求待根审

control/REQUEST.json固定AI395 /usr/bin/python3.14原ELF、CPU0、512MiB、CPU240/241、科学270、alarm285、owner295+5、outer360。新create-only root/key。H_REQUEST_PENDING_GO.json只是未执行请求；root决定发布及唯一GO。stage_once.py只落源码/请求字节、核seal和AST，不导入科学源。

139原角色路径保持不变，head-free结果也从原已持久prepared路径只读。没有需要临时猜填的数据/profile SHA。输出最多4096文件、每件16MiB、总256MiB。

## 比较限制

这是splitter+memo联合方法；同起点/DP/CPU/墙钟预算，额外阈值RNE最多95,232单列。没有自动延续，节省DP也不追加批次。cache全miss或U不改善均保留实际结果。前序frontier诊断的UNKNOWN不在本包中改写，本包未读取任何诊断actual结果。

PROOF.zh-CN.md给出覆盖/缓存/Bellman/退出证明。单个不可实现relaxed witness不是剪枝依据。风险仅继承既有AXIS1下界权威；上界放松风险，不能叫风险可行域最优或全Actor等价。后续若要提高L，另冻有限候选及完整Actor/五门，不加入fresh12。
