# 已安装 HIA 的实际观察及 NDU 目标边界

更新：2026-12-15（America/New_York）。本包保留已发生的只读/工件操作，不新增编译、模型、价值 DP、采用或回滚调用。

## 当前接口确实可达

此前 backend describe 的 exit127 属于 2026-11-22 的保留作业，不能用它证明当前解释器缺失。后续只读文件身份表明原解释器路径已存在；2026-12-15 14:07:20.600 UTC 的新 hia_artifact 操作实际 succeeded、exit0、完整持久输出，job 为 1a27a0774fd-10ced-1d93e。返回的完整报告与原启动、terminal 和输出均在 fresh_artifact/ 内。

实际保留948 B source-reference JSON，SHA256 e0bf3d945cadb9948b4a76ef4d6d5e6064b970dc4effdf159d7f2593bc4be40c。返回明确 content_admitted_as_program=false、execution_authority_granted=false。这只关闭“当前工件入口不可达”的误诊；没有导入程序、编译、推理或采用模型。

## 语言与目标能力的边界

绑定已安装 catalog 61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8、backend 929d12c5e99c8df5cc8c138aad7e9d527560b31dd8953126beec0a2920f0febe、worker 7f767953145e722f4cf62cbb4e3617fa2f9b388f3940ad926b5bb9a7309ae642。它们与新仓库源码身份分别保留，不能互相替代。

backend 声明 Core v1–v8，x86_64 Linux，integer/bool scalar ABI，至多一个 scalar/unit 返回；checked integer、buffer 和受限所有权算子可用于现有 Q32 值核及词编辑。直接发对象码，不用 LLVM 或外部 assembler；共享链接仍用 GNU ld。self_hosted=false、universal_backend_refinement_proved=false。已执行的专用 native 科学有各自原镜像和回执，本接口观察不会把它们升级为完整语言证明。

五份原 schema 的完整字节已绑定原 terminal 作业：compiler、target、objective、workload、cost policy。这里没有凭 metadata digest 声称源码正确或授权执行。

## 程序优化目标不等于模型 NDU

实际 objective schema 只接受 latency_ns、artifact_bytes。required_claims 只能在 core_admission、behavior_equivalence、lowering_refinement、encoding_check 中选择。workload 是1–512个有限 scalar 输入案例，最多128个参数和一个返回。它能证明或测试声明范围内的代码性质，不能把“改进模型能力”隐含在代码运行更快里。

Weight-Space Programming 应保留两类相互绑定的证据：一类是精确参数/图/代码身份及 native 执行正确性；另一类是原科学目标、完整策略前向、费用、尾部风险、数据范围和分布外评价。权重改变本来可能改变行为，不能以与父模型行为等价代替科学收益验收。NDU 的目标 schema、候选选择和风险门需要单独正式实现与验证，不能把未支持 metric 填入现有接口或跳过 owner 权限。

## 原生风险核的可行推导，尚未执行

对收益 X 的下侧 CVaR，α=1/20，有 CVaRα(X)=supτ{τ−E[(τ−X)+]/α}。若 τA 是固定 baseline 的 α 分位点，则用候选在 τA 的期望短缺可得其 CVaR 的下界；该下界不低于 baseline 的已验证 CVaR 时，得到充分保护证书。ES0 则为 E[(-X)+]。

因此已有有限图值核可望复用：将终端效用换为 posterior Bernoulli ±1 扣累计费用后的短缺值，并将原路径上的新增收费项设为0，避免重复计费；保留原合法动作、转移概率和全部图绑定。还须证明输入量化、概率舍入、DAG累计误差和混合分布计算的方向。阈值按每个固定组的 baseline 混合分布定义，不能把16个根各自 CVaR 的均值当成混合 CVaR。

这段是后续设计推导，0新风险 native 调用；未证明当前适配器已经接受该语义，也未发出模型采用许可。

## 接线状态

P1 已定位原四字段 wire 与旧 worker id/timeout 改写的断口；retained_owner_route.rs 与22个 sibling 测试目前仍是源码。当前可用主机没有仓库 AGENTS.md 指定的 dev 别名；Rust 构建与 Done 门未执行。默认 owner 表、安装资格、原 job 状态恢复、预算、generation 与现有锁必须通过正式集成。不能把一次工件成功冒称完整自主 inspect→plan→edit→verify→rollback 已上线。

外部 Agent tokens/time 未知仍按 unknown 记录，不记作零。现有风险数学、native 科学结果和控制故障窗口保留各自证据范围；失败/未知旧作业原样保留。
