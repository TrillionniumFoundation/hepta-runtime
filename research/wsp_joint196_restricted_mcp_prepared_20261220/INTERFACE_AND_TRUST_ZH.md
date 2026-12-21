# Joint196 受限 MCP 规划接口：准备稿

本稿在已通过一次11项隔离测试的 host Rust Joint196 planner 与精确线性 checker 上，准备四条只读研究路由。当前仅源码、接口及资格计划已写出；编译、测试、新server、真实MCP调用均为0。原成功的 gzip/F64 owner 与 stdio 事件保持原结论，不把新适配层写成已安装。

## 接口与权限

| 路由 | 调用者可提供的参数 | 固定内部来源 | 输出及效果 |
|---|---|---|---|
| `weight_joint196_catalog` | 预期注册表SHA | operator配置的注册表和原语义目录 | 家族语义及至多8个已登记plan key；只读 |
| `weight_joint196_prepare` | 注册表SHA、plan key | 固定完整PlanParams、保存结果、终态 | 原PreparedPlan、Q147坐标变化和原owner PatchRequest；不执行patch |
| `weight_joint196_check_linear` | 注册表SHA、plan key、预期plan SHA、batch key | 固定候选Q147、行文件及compiler/manifest身份 | 原BigInt checker精确余量；不产生新候选 |
| `weight_joint196_prepare_inverse` | 注册表SHA、plan key、预期plan SHA | 已登记原owner subject及当前原owner只读subject | 原RestoreRequest；不执行restore |

请求对象均为closed object，只含有界key和预期SHA。调用者没有ApprovedEvidence、权重、行系数、路径、预算、compiler、ELF、profile、state root或质量覆盖参数。请求中的SHA只断言已经安装的身份，不会成为新的信任根。

新增operator配置 `weight_joint196_planner` 含固定registry路径、长度、SHA及必须为false的production_enabled，并要求既有weight_gzip_f64_hia安装存在。缺配置时四路由不列出，直接dispatch也拒绝。工具不能安装或修改配置。

## 注册表与证据

注册表首次使用时通过原 `rea_files::read_private_bounded` 读取：描述符相对打开、不跟随符号链接、固定owner、单链接、mode0600，沿用原打开描述符的前后元数据检查。完整捕获字节必须匹配operator配置的长度/SHA，随后缓存不可变Rust值。不能因为调用者交了一份完整JSON就把它视为批准证据。

每项登记固定完整PlanParams文件、保存结果、保存owner终态、预期plan_sha256和EvidenceRecord。EvidenceRecord只能从固定注册表转为原函数的ApprovedEvidence，没有对应MCP参数。引用文件每次重新核字节pin；result和terminal的SHA还必须与EvidenceRecord一致。witness、约束来源、路径、预算、problem身份都来自固定PlanParams，调用者不能保留模型SHA而替换其他内容。

这确认的是来源关系和固定字节。operator仍须独立审阅原评估；适配层不会把结果里的passed字段解释成新的质量证明，也不会重跑evaluator。compiler/evaluator、law、完整世界manifest身份保留在原合同中。若高权限主体能改运行中二进制或operator配置，该主体不在本接口隔离的caller权限内。

## 精确线性检查范围

复用原 `weight_joint196_linear::verify_batch`，不改字节解释或strict tie。Q147从已通过原prepare检查的完整target196 literal字节提取，没有新的F64/F32舍入或浮点点积。每批1–256行，系数、RHS、有序坐标仍由原checker验证。

batch绑定完整行文件、plan SHA、family、起始行、行数、原family manifest、compiler、arithmetic-contract SHA；行区间不得超过原PlanParams声明的family行数。只允许reference/path/target比较与quantization-reserve线性行；Belief trust和二次parent radius从该路由明确拒绝。原行文件SHA与checker规范JSON SHA分别保留。

登记来源不等于重编译来源；选中一批不证明全域覆盖。whole_design_coverage_checked、native_policy_or_value_verified保持false。不能从部分线性约束通过推出原完整36364约束、Actor、DP、root改善或新世界质量。

## 原owner仍是唯一publication与inverse实现

准备函数直接返回已有 `weight_artifact::f64_gzip::PatchRequest`。完整gzip、真实196投影、全部non-Q原JSON、步长、retained transaction、intent/return、atomic publish和失败恢复都由原owner负责；source-step预算不替代parent-centered radius。

逆计划需要operator登记的原forward subject。先读其原字节，再调用原 `f64_gzip::evaluation_subject` 核当前私有artifact；两者JSON值须一致。随后原bind_inverse核source/target/head、generation=1、原gzip、non-Q保护、无线上指针修改和原artifact namespace，返回已有RestoreRequest。不会另造owner存储或journal，也不会把未知native终态变成可重试状态。

Agent可将计划传给已有patch/restore工具；本层不自动写入、不覆盖原owner权限。原四条gzip工具保留现有语义，本层没有增加替代写入口。

## 科学边界及当前状态

这是已知literal binary64 Joint196家族，保护Belief49与全部upstream/non-Q；不能套用fixed-BP4、ACT64、all-F32或BF16布局，也不能说已实现HeptaTrader的First-Passage/Reset。目录来自人工核验，不是自动发现任意电路。host BigInt checker不是HIA原生LP、约束编译器、Bellman solver或最优权重规划器。

所有响应固定quality_admission/global_NDU_promotion/production_eligible=false。all49/连续theta只绑定其已曝光设计；Fresh6已观察到的回退不因接口而消失。登记旧结果允许可追溯准备和检查候选，不允许升级为全局promotion。

新增4个Rust文件，包含8项wrapper/registry fixtures及2项schema/disabled-dispatch fixtures；仅在独立overlay改变mod.rs、server.rs、runtime/config.rs。原3个已资格host core及8个owner/core/lock文件保持字节不变。基座722项，虚拟闭包726项，719项旧文件原样保留。新server/config/mod会改变适配层身份，原stdio资格不能替代新server资格。

尚无可投入真实调用的operator registry。实际接入必须从已保存原证据逐字恢复PlanParams、row batches的编译来源及原owner subject，不能虚构样例hash。synthetic fixtures只能用于软件功能资格。本轮没有新binary、没有修改服务配置或持久模型；下一步build/test/stdio须另冻及release。
