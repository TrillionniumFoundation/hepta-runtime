# 根审阅：固定见证Q147单次LP（IO v2）

完整读取8个科学Python模块、方法证明、冻结协议及错误路径；核对v1/v2完整包的UTF-8字节与SHA，以及v2的22个seal成员。v2只改变请求及实际输入/输出路径等控制元数据，8个科学模块和输入byte pins逐字不变。先前作者的纯AST检查保持其原执行归属，没有记为本次新实验。

核心弱对偶成立：对任意非负归一乘子，t不超过加权原margin加R乘合并系数L1。证书从原H和未舍入m重新组装；数值LP的小项删除、RHS舍入与HiGHS状态只参与提案。U_actual<0排除参考实数closed-label box；0≤U_actual<tau仅排除注册uniform子域。不存在有效对偶提案时保留平凡t≤1，不把solver失败当不可行。

物理存储为4×48和独立bias；原合法Q用精确48项实数和构造参考几何。目标固定为iid_00/245由3到1，其余15065标签不变。预注册的同H/mask/fixed-terminal扫描先于LP，最多一次h.run及一次序列化候选。实际delta必须是读回F64新词减父词，全部196词、B49、非Q字段、actual box及first-index/uniform门单独验收。

当前没有完整原NumPy/BLAS全域H或terminal不变性证明，也没有统一机器误差界；因此参考模型排除不构成原机器程序排除。几何通过仍只是FULL_FORWARD_PENDING，accepted始终false；NDU收益只可在后续同local M完整前向动作表一致后转移既有反链值证明。

资源合同保持单CPU、1GiB AS、110/120 CPU秒、150秒内层、180秒外层，单HiGHS30秒。磁盘满导致的字节恢复失败与source无关；原件已在另一临时卷恢复并核完整SHA。发布时本地执行环境离线，尚未派发此唯一请求；需要恢复执行环境并重新核存在性/profile，不能把恢复字节当H重算或LP运行。Colab正式平台探针已经成功，整数native路线优先接入；本LP仍绑定既有已资格数值库，任何平台变更须先显式改封。

PLAN中vendor_source_root是继承的未消费字段；本LP没有导入Actor。当前0新碰撞扫描、0LP、0候选、0forward、0DP/训练。未来候选前向也没有随此包获执行。
