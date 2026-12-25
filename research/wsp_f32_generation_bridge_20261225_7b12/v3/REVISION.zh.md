# F32 六因子完整 generation：v3 输入合同修订

v1 的缺失原始 pyproject.toml 和 v2 的过长内联工作负载均完整保存。v2 已通过原 523 文件资源初始化，明确在 hia_artifact admission 返回 E_HIA_SCHEMA：112,988 字节 workload 超过 65,536 字符内联上限。完整四调用 journal 没有 context、emit、evaluate、owned lease，故 VM/native 确认为零；8 次结构拒绝、1 次原 head factory、6 次初始复制及实际 CPU 不为零。

## 原工具的文件入口

原目录已经用 artifact_roots=(run,) 显式授权。原 schema 支持 source={kind:path,path,expected_sha256,max_bytes}，最大 8 MiB。新小客户端仅把同一三例 workload 通过该入口交给原服务；原服务仍以目录句柄逐级 no-follow、稳定读取、完整 SHA 取得真实字节。较小 source/objective/cost artifact 保持原内联方式。没有改变编译器、catalog、安装、权限或既有额度。

三例 JSON 对象与现有 evidence 编码逐字相同：112,988 B，SHA 9f37e9c1158459f82de7a21e5370d669db3a81cddccbe9d4682488a76896523a。没有拆分 workload，没有增加原 6 次 VM、6 次 formal native、6 次 owned native。

## 在 Torch 之前检查全部确定输入

contract_preflight.py 在第一次 Torch import/factory 之前执行。原 catalog validator 检查 15 个固定请求模板，覆盖 discovery/read、全部 artifact、context、candidate、core verify、emit、encoding verify、evaluate、结果分页及 adopt。未来引用明确是未签发的语法占位符，不能用于真实调用或授权。

同一次预验核原三例 workload、56,232 字节快照和 65,536 字节 wrapper extent。两个候选各三次 owned invocation 的函数、标识、参数类型和长度逐项检查。一次原 host Core assembly 验证 patch_f32(readbuf,mutbuf)->u32 与原 buffer ABI；不 emit 机器码、不执行 VM、不跑模型，费用计入 host phase。

真实调用仍消费原 server-issued 引用，经过所有身份、后端、质量和限额检查。静态 schema 成功不证明未来执行成功。

## 有限准备资格与失败保留

首次纯主机预验 a 错写 u64 return guard，原导出实际为 u32，因此模型前即拒绝。失败源码、trace、一次 host assembly、CPU 0.261581878 s 已完整保存。仅修正预验 guard 后，独立 b 资格通过 15 个请求模板、6 组 owned 参数和 10 项检查；CPU 0.228322165 s，wall 0.230438874 s。

负例覆盖原路径完整读取与过小读取界、越权目录、符号链接、两个 schema 长度上界加一、emit 缺参数、buffer extent 加一、文件改变及零派发。两次准备均 0 HIA service、0 VM、0 native、0 Torch、0模型前向、0梯度；不覆盖原失败记录。

## 唯一正式阶段与开放范围

v3 使用新的 create-only 目录、request 与 physical owner，不重放 v1/v2。外层120 s、CPU59/60 s、driver89 s、context30 s、native5 s、内存和资源预检原样不变。

两份真实质量均 false。此次只允许 native 变换、fresh load、消费既有 false、拒绝/丢弃和 current 不变验证。正向科学采用、发布后恢复、完整 encoder、已安装 MCP 接入仍不在本轮资格范围。Python/SQLite 持久协调不称 HIA 原生。
