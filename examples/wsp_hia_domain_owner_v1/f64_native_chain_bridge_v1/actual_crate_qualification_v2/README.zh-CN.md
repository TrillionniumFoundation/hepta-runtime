# F64 原生闭环：真实 Rust crate 资格执行包 v2

**状态：所有远端 stage、Rust 编译、25 项测试、fmt、clippy 和四次原生调用均为 NOT_RUN。** 本包只提供可由根节点审阅后提交的两段实际开发机请求；没有将已有 Python 控制检查或 AST 解析计作 Rust 通过。

## 1. 复用的是哪一个已执行环境

原 native34 实际请求绑定 **ai395 /usr/bin/python3.14、Rust 1.95.0 的绝对工具链路径、CPU 0、8 GiB H 内存上限**。原实际 RESULT 为 39,022 B，SHA256 `a4df57b10c318f0f48f5e7fbd61907d2c7689b8c114ee827572bbe3384cc672c`，原 34 项通过且全部子进程已回收。这里没有新的主机探测，也没有证明一个字面名称为 `ssh dev` 的 alias；请求复用的是原已验证开发环境的实际 H 接口。依仓规，Rust 不在本地执行。

v1 stage 已实际失败并完整保留：错误为 ORIGINAL_MODULE_EXPOSURE，formatter/build/test 均 0。它误要求原模块已是 public。v2 精确接受原 3,641 B/feb6ef… 的 pub(crate) 模块，只在新副本把唯一声明改成 pub mod，并保留整文件前后 pin 和单行差异；不修改旧 workspace 或生产注册。新目录、新 operator key；原 35 件源码及 25 项测试定义保持逐字相同。

原成功 workspace 是 **6ca0a2a6… 的完整导出树**，并非带 .git 的 checkout。参考研究提交 24cba573… 的 src、Cargo.toml、Cargo.lock、vendor、规则与工具目录 Git 对象完全相同；根目录只有 examples 对象不同。比较完整写入 TREE_COMPARISON.json。这不能用来虚构 HEAD，因此旧 35 文件包中的 INSTALL_ISOLATED.py 原样保留但本次不调用。新 stage 用原完整 inventory、7 个已安装覆盖项和原实际 RESULT 的 12 个最终目标 pin 逐项认证 11,028 文件、250,115,930 B。

## 2. 一次 create-only stage

UNEXECUTED_STAGE_REQUEST.json 已含完整 argv 和 284,700 B stdin carrier。外层先核整个 carrier 和 stage 源；stage 再核 35 件原包和五件控制源，检查 Python、CPU、内存、磁盘、原源完整身份。任何必要角色缺失或不符即失败；不下载、安装、改写缓存、切换编译器或另找源码。

只创建新的任务根 `/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v2`。原成功 workspace、原 target 和生产注册都不写。先在 `unformatted_source` 保留精确安装副本，再建立第二个 `workspace` 并运行一次真实 `cargo fmt --all`，逐文件保存完整改变后的字节与 unified diff。这个格式化派生不会反写封存的 35 件源码；所有修改必须限于 Rust 文件且受数量/字节上限约束。根节点应读取实际差异和 SOURCE_SNAPSHOT 后，单独批准新的编译请求。

原 rustc/cargo pin 从原 probe 读取。rustfmt、cargo-fmt、cargo-clippy、clippy-driver 必须存在于同一已观察工具链目录，stage 将实际哈希和读取版本；它们当前可用性仍未宣称已确认。stage 不编译、不测试、不调用 F64/HIA image。

## 3. 一次真实 crate 资格

stage 成功后生成 UNEXECUTED_QUALIFY_REQUEST.json，把实际 STAGE_RESULT 的完整 SHA 绑定进请求，**不会自动运行**。资格 owner 使用新独占 target、offline/locked、单线程编译、目标 crate OPT0/CGU16（与实际 native34 一致），依次执行：

1. fmt check；
2. 构建真正 all-features crate 测试 ELF；
3. 从 ELF 列出新命名空间，必须恰为冻结的 25 个测试；
4. 每项以独立进程、exact 名称、单线程执行，并检查实际一项通过、零忽略；
5. 构建真实 operator example，但不运行它；
6. 全 targets/all-features clippy，warnings 为错误。

fmt 或单项测试失败会原样留存，随后可收集独立诊断；实际构建/资源/进程回收错误会停止后续工作。任何失败不以少测、换 feature、改源或宽松 lint 自动补跑。旧 34/30 项资格不执行。所有命令、完整 stdout/stderr、返回值、二进制 pin、前后全源码摘要和回收记录写入新目录。

这并不宣称已经完成仓库全部 CI：no-default-features tests、release builds、全 targets nextest 仍标 NOT_RUN。

## 4. 有界 owner 和失败证据

stage 主工作 alarm 150 s、最终收尾硬 alarm 20 s、H 180 s；资格工作 alarm 2400 s、收尾硬 alarm 20 s、H 2460 s。1 CPU；编译子进程 AS 6 GiB，资格 H MemoryMax 8 GiB；父进程独立 AS/CPU 限额见 CONFIG。每次子进程另有 wall/CPU/内存上限，父过程是 subreaper，独立 process group、PDEATHSIG、TERM/KILL/wait 记录。

收尾硬时限耗尽或外部 OOM 可能使最终 receipt 不完整；该情形保留 claim、原日志和 H 权威状态，不能称已完整回收、成功测试或安全回滚。UNKNOWN 只观察原 key，不能重新提交。完整编译日志不打印为 H 大 stdout；逐文件保全并记录 SHA，普通流和总量超限则失败。

## 5. 科学边界

本包只资格 Rust 适配器的编码、完整 u64、全帧解释、同一 intent 只观察、candidate CAS、inverse 与 ROLLBACK 计划。真实四调用 A→AXIS1 仍需根节点分别绑定实际安装后二进制、原输入、Runtime 配置与计划，并另行执行。25 项中没有伪造 opaque 成功终态，也不调用实际 HIA image。

BP9 接入另列 BP9_AUTHORITY_NEXT_VERSION.json：必须有自己的父子 checkpoint、完整实际质量 authority、相应 objective/风险语义和原生证书，不能继承 AXIS1 的 192 项结论，也不能把相对 A 的风险通过写成相对 AXIS1 的风险通过。本次固定 A→AXIS1 不变。
