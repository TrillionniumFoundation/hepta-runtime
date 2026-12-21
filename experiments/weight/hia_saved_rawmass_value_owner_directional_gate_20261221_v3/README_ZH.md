# Typed value owner：方向修复已编译，五补丁执行待准入

V5 修正构建已经真实通过。完整 test ELF 为 214,954,256 B，SHA `ded84345c6a67b979cf9ac4ea3e0aea6c06c3b3d047228d3e86f664038362955`；本快照冻结新的五补丁功能请求，尚未运行它。完整新准备包已存 Library `libfile_fde3_f-3f08c92c93c48191b2d1cd09ee3d34f2_8da960a3c0b48191a74898256d846263`，46 成员、1,937,344 B，SHA `1d2a3371e40e4804f2a8d29b9208f92a8d0bf02e58dafb5d665936856da87746`。该包在本 README 之前冻结，不声称包含此后发布说明。

## 原错误与最小修复

旧 V2 请求已经实际调用一次 forward 和一次 inverse，并完整恢复 R3。它在消费 upper 图时，被旧代码无条件的 `negative_numerators == 0` 检查误拒，因此 known-loss 分支尚未完成。新源码将残差方向按 lower/upper 分开，并严格核非负 u64 计数、checked 求和、方向、零拒绝和哨兵。新增22个固定纯元数据用例，预期6接受、16拒绝，不重跑原24图。

V4 构建因测试调用了不存在的模块路径失败，实际测试和 native 调用均为0；V5 只将该测试调用改为同级 `super::rawmass_value`，production consumer 与十二源 implementation 保持不变。V5 原job `1a29782fced-d253-2c5b` succeeded/exit0；Cargo399条原JSON及两流、全源前后绑定均已保全。

## 已完成事实与待运行范围

| 项目 | 事实 |
|---|---|
| V2 失败功能请求 | 2次真实HIA patch，完整R3恢复；未完成known-loss consumer |
| V4 构建 | 一次Cargo，失败；0测试、0native |
| V5 构建 | 一次Cargo no-run通过；0测试、0native |
| 新V3功能准备 | 原27输入、原24图证据和原HIA patch ELF全部固定；4执行文件已staging并逐SHA核实 |
| 新V3将执行 | 22元数据检查，随后3forward+2inverse、6intent/5return和1显式合成UNKNOWN前缀 |
| 执行状态 | 本快照尚未启动；根节点按冻结REQUEST唯一准入 |

正常完成、参数不一致、owner/generation不一致、完整负价值、证据缺失、inverse未知与不重放分别保留。独立Python检查器核22个实际typed metadata结果及所有真实native journal、full-u64返回、完整196字输出和完整R3 gzip。原46686的旧23/新4失败仍保留；本任务不提高fcfc模型质量，也不把保存价值消费写成重算了24图。

新请求维持child CPU30/31s、wall60s、父90s、outer100s、AS/Memory1GiB、实际cgroup40s门。原V2实际cgroup CPU5.545821s、V4构建77.919016s、V5构建224.541656s分别记账。若新五次全部通过，累计真实patch才为7；未知执行绝不自动重发。

V5小原件包已Library `libfile_fde3_f-76bfd542e8f0819193328f006f92b198_8da960a3c0b48191a74898256d846263`，54成员、221610B、SHA `f362b2becb026e2e964b5d264e7d5aae4af91b4d1e9e68695818add336709480`。214MB原ELF仍在原remote位置并已全SHA核实；尚不声称大ELF已上传Library。

这是研究二进制内的typed owner事务资格。MCP transport未运行，当前live MCP F64入口仍未验证；不修改生产pointer，不冒称实际crash恢复，production资格保持false。旧失败与新冻结快照都不回写改成成功。
