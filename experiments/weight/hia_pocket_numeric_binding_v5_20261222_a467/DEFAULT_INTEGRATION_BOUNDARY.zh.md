# 默认 HIA 入口与 WSP 原生机制的接入边界

记录日：2026-12-22。此文件描述 v5 发布时已观察的事实，后续接入资格另立执行身份。机器原回执与固定来源在 DEFAULT_ENTRY_EVIDENCE.json。

## 三个版本必须区分

|对象|实际固定身份|已建立的事实|
|---|---|---|
|当前 h 工具默认入口|worker7f767953145e722f4cf62cbb4e3617fa2f9b388f3940ad926b5bb9a7309ae642；backend929d12c5e99c8df5cc8c138aad7e9d527560b31dd8953126beec0a2920f0febe；catalog61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8|fresh manifest/backend/workload 原身份读取均成功；不是失效venv|
|WSP v3/v4/v5隔离原生资格|Hepta329f2fa161091262ae6f24bff91256a66047e4f5；catalog28673df88e8a1af7403b68c200f6c39df3f63bc9b3b491e349db07326395be2f|真实v9 borrowed-buffer native消费与完整F32事务已执行|
|Runtime9547839源码默认配对|Hepta2d69147fba56a459417a461ac4fb9e2bdcd40bf3；catalog6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18|源码和workflow明确的下一配对；不是当前安装证明|

当前默认backend的core_schemas只有v1至v8，external_abi明确为integer/bool scalar输入及最多一个scalar/unit结果；workload参数同样只接integer/bool/null。内部拥有buffer指令不等于对外borrowed-buffer ABI。manifest列出的consumer_api为Python的 HIAAgentService.acquire_slot/invoke_lease/release_slot。

曾额外请求language_schema=hepta.hia.program.v9，收到“catalog requires an exact primitive schema”。这个请求不是正确的primitive目录选择，保留失败但不用于推断ABI；ABI结论来自上述完整backend/workload原文。一次CI运行查询因连接器endpoint不受支持而失败，未取得当前source-pair运行结果，不推断成功或失败。

## 固定源码指出的正式门

所有链接固定到Runtime9547839：

- [hia_provider.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/9547839eb1c613d2878ff81e5ae8283b2048b3da/src/mcp/hia_provider.rs) 的 validate_profile 要求三份安装SHA合法，worker catalog必须等于该Runtime二进制内嵌catalog。源树允许读取路径、不可变安装/可变state分离、权限、执行profile门仍然有效。
- [hia_contract.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/9547839eb1c613d2878ff81e5ae8283b2048b3da/src/mcp/hia_contract.rs) 的 ContractView 仅保留ef881、ecba、967184、4a5、ebe五类旧catalog。这份源码没有当前live61325或隔离28673的旧owner观察分支。保留catalog不授权新执行。
- [hia_worker_release.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/9547839eb1c613d2878ff81e5ae8283b2048b3da/src/mcp/hia_worker_release.rs) 验证固定安装receipt、原worker entry/ledger/terminal完整绑定，不能只替换一个Python文件或把v9标成v8。
- [source-pair文档](https://github.com/TrillionniumFoundation/hepta-runtime/blob/9547839eb1c613d2878ff81e5ae8283b2048b3da/docs/HIA_SOURCE_PAIR_INTEGRATION.md) 与 [原audited workflow](https://github.com/TrillionniumFoundation/hepta-runtime/blob/9547839eb1c613d2878ff81e5ae8283b2048b3da/.github/workflows/hia-audited-candidate-integration.yml) 均固定Hepta2d69147；原180秒cold、语言/Typed、真实Runtime MCP+SSH等门不能由旧pair结果替代。

因此一次默认切换必须有新的准确Runtime/worker/backend/catalog闭包和原流程资格，并保留旧入口/原账本的观察路径。不能把我们在329f上的局部机制通过当成6b新pair的生产部署通过。现阶段未切换任何HIA默认路由，也未改动其他对话的资源owner。

## 原生与宿主职责

|功能|本项实际实现位置|限制|
|---|---|---|
|F32词有限性、位比较/CAS payload|HIA v8 scalar原生函数|scalar模式仍逐编辑word调用；每页宿主批次只减子进程数量|
|整页输入快照/范围/排序/有限性验证、字节级写入|HIA v9 readbuf/mutbuf原生函数|每页一次native调用；固定编译器资格|
|全对象页计划、全写集限额、父/候选SHA、owner CAS|Python宿主|没有声称HIA自举或移除宿主|
|持久intent、原request重放、unknown保留、全对象发布|Python+SQLite owner|不是训练进程参数内存owner，也不是完整checkpoint替换服务|
|完整原字逆操作|HIA每页执行，Python核完整父字节|失败或unknown不能宣称回滚成功|
|A11来源、contract、父anchor及有限资格绑定|新增Python helper|不提供新candidate quality证书|
|模型前向、NDU目标评估、保护集与收益判定|独立模型/质量宿主流程|本项0新增forward，未宣称能力提升|

v3合成6142修改词的forward+inverse：scalar12284 native调用/12子进程/0.884565838s子进程wall和；buffer12调用/12子进程/0.978368621s。真实Pocket3070撤销+inverse：scalar6140调用/6子进程/0.454396105s；buffer6调用/6子进程/0.468205853s。调用数降低没有在这次观测中降低wall；这些是单次机制成本，不能宣称统计性能优势。

## 下一阶段具体实现边界

1. 在新的owner版本中持久绑定整事务最大页数、native调用数、CPU/墙钟预算，包括forward、质量等待与inverse成本，并对预派发拒绝、超限、重启、失败逆操作验证。现有v4已有每子调用原context限制和实测外层45CPU/60wall约束，但未把累计成本作为可复用owner合同。
2. 从既有正式安装manifest定位准确Runtime二进制/Hepta闭包，先在独立state中做当前6b配对的实际MCP/SSH v9资格，保留所有原流程门。不能猜测二进制或重复大编译。
3. 明确旧61325 owner、旧工具请求和原job如何继续观察；只在现有原身份上读，不通过新key重放未知effect。
4. 真实模型参数owner需要同时绑定tensor存储表示、完整父checkpoint、当前训练epoch及数值合同；raw norm-anchor事务不能代替嵌套B(Ax)的模型前向检查。当前无可采用的新scorer1候选，不能制造质量接受。
