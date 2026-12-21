# Q32 NDU 矩形区间：原生上下界资格

日期：2026-12-21。两个 HIA 区间入口已真实发射为 Linux x86-64 共享库，并通过全部预定用例。288 个用例的四种角色记录均与预先冻结的整数 oracle 一致：每种角色 268 个正常返回、20 个 trap。交付时另以只读程序重建全部 16 页原测量并比较 1,152 个保存记录，未重复原生、VM、模型或原后验校验器执行。[结果](RESULT_PUBLIC.json)、[完整公开观察投影](OBSERVATIONS_PUBLIC.json)。

本次闭合的是产品标量数值原语：对给定独立整数矩形计算原 Q32 单步公式的精确上下界。尚未把神经网络输出、状态误差或共享约束自动转成合法矩形，没有产生新权重或 NDU 收益改善。

## 实际结果与调用数

| 项目 | 保存的原结果 |
|---|---:|
| 固定矩形 | 144，其中134合法、10非法 |
| 固定用例 | 288，分别调用lower/upper |
| baseline native / candidate native | 各268返回、20 trap |
| baseline VM / candidate VM | 各268返回、20 trap |
| 正常原生实测调用 | 536 |
| 启动并回收的trap子进程 | 40 |
| 原生用例尝试 / 子进程 | 576 / 42 |
| VM用例执行 / 子进程 | 576 / 2 |
| 原冻结后验校验器 | 1进程，PASS |
| 模型前向、训练、权重编辑、生产adopt | 均0 |

计数来自原 `native_runs` / `reference_runs`：每个正常批次明确记录268次实测、重复1、warmup0，每个trap有独立启动、返回码和回收记录。四种角色记录的数量本身未被当成调用次数。baseline与candidate是**同一个共享库和Core**；目标artifact_bytes两值均17,936，原结果`unchanged`。这不是质量、速度或优化收益比较。

## 数学与实现范围

固定S=2^32，计算 `clamp_[L,H](I + RNE(D*U/S))`。有号量以i64补码字传入，D为[0,S]整数。接口验证整个合法矩形；RNE为最近整数、恰半取偶。对固定D≥0，函数关于I、U单调非减；固定U时，折扣的单调方向由U符号决定。因此lower取I_low/U_low，U_low负时选D_high，否则D_low；upper取I_high/U_high，U_high负时选D_low，否则D_high。端点属于独立矩形，所以两极值可达。

完整推导在原冻结 [METHOD_ZH.md](METHOD_ZH.md)。极值精确不表示内部每个整数可达；舍入和投影平台也不保证输入严格变化产生严格收益。多时点独立选择时可以数学归纳；若存在共享预算或相关约束，矩形递推通常只给外包界。本次实测为单步两个入口，没有完成多时点产品事件API。

模块3函数、2公开入口、9块、112操作；原`ndu_q32_step`函数对象不变。8个u64参数顺序为 `(I_low,I_high,D_low,D_high,U_low,U_high,L,H)`，包含栈参数，实际资格没有被旧5参数helper代替。直接后端发机器码、GNU ld 2.42链接；原build记录无C、Rust、LLVM或外部汇编器生成本模块代码。宿主Python编译器和控制仍存在。共享库17,936B、对象6,232B、canonical Core16,840B，SHA均在结果文件。

Core admission表示安装中checker接受原Core；encoding check表示**同一实现**重新发射和链接后字节一致。后者不能排除共同实现缺陷。1次显式emit之外，encoding check本身包含重发射/链接，不能将全流程写成只有一次底层编译。独立全域Core-to-machine精化未请求、未证明；有限native/VM用例不替代ISA证明。

## 冻结与原始证据

完整预执行包101,434B，SHA `dfe898bdd85fa2b1aed040677a766248a4696b9c8686fabd0d5d59ffc176b164`，保存于10:22:40.379532 UTC，早于首context回执10:23:59.405975 UTC。独立文件元数据查询、保留ZIP及43个manifest成员均核对通过，含release、owner、校验器和workload。

完整workload保留全部预期；wire仅移除268个正常预期，保留20个trap以维持原异常子进程规则。原后验校验器核对全量oracle。所有u64字使用原JSON文本或Python整数，未经过JavaScript Number重编码。

原测量995,799B，SHA `87e8b08ba1381cb4dd0c01f4d8df3ead38bdd7f2ae829945d9b2970bc14b8e94`。16页原响应、游标链、正式终态和另外5个原件读取均保留并独立重建。公开观察表是原测量字段投影，不能冒充原完整文件。完整回执、二进制和工具上下文在私有证据包保全。

## 成本口径

| 保存测量 | 原值 | 范围 |
|---|---:|---|
| oracle准备child CPU | 0.13114599999999998s | owner回收child |
| oracle准备wall | 0.13442699299775995s | 同一准备进程 |
| baseline / candidate正常native FFI累计 | 938735 / 914683ns | 各268次，含ctypes开销 |
| baseline / candidate trap子进程wall合计 | 24851767836 / 24801891968ns | 各20子进程，非CPU |
| reference阶段wall | 11461612214ns | 含阶段开销 |
| 原后验child CPU | 0.119674s | owner回收完整child |
| 原后验owner wall | 0.16660053099985817s | 非远端全事件 |
| 校验器内部CPU | 23990369ns | 嵌于上项child CPU，不再加总 |
| 服务端总CPU / Agent总成本 | null | 缺完整无重叠计量 |

服务历史cost ledger仅保留不可变handle，未下载或估算总CPU。微秒级正常调用时间不是总实验成本，也不能从两个相同库的一次顺序测量主张加速。交付只读核验属于证据处理，未追加native/VM/模型调用。

## 用途、剩余工作与文件

真实执行图已给出可信输入集合时，candidate upper≤固定基准根值可排除集合内严格改善，candidate lower>基准是相应范围内的充分条件；区间重叠保留未决。仍需把真实网络参数、状态表示、误差和共享约束绑定到这些区间，接入规划器及质量准入/回滚，再验证根收益。本事件没有把host LP或缓存结果称为新原生求解器。

[PROTOCOL_PREPARED.json](PROTOCOL_PREPARED.json)和[POSTCHECK_PREPARED.json](POSTCHECK_PREPARED.json)保留历史冻结字节，`PREPARED_ONLY`不改写；实际结论另存结果文件。原[source/prepare.py](source/prepare.py)及[source/qualify_measurements.py](source/qualify_measurements.py)本次交付均未重跑。新增[source/review_saved_evidence.py](source/review_saved_evidence.py)只比较已保存的原件和结果。逐文件身份见[PUBLIC_MANIFEST.json](PUBLIC_MANIFEST.json)，原字与公开投影区别见[PROVENANCE.json](PROVENANCE.json)。重新native构建仍需同一身份的HeptaRuntime后端/链接器；读取本目录不能当作重新执行成功。
