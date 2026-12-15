# 当前 Linux executor 的 HIA 原生产物盘点

## 结论

**已经恢复三个有既存构建身份的 Linux x86-64 ELF 共享库，使用它们不需要新的 Rust 构建或 H 服务。** 本轮仅把公开 Git 中已归档的原字节取回到独立任务目录，核验了三个原始容器 Git blob、SHA-256、全部 35 个 ZIP 成员以及三个 ELF 的头、动态依赖和导出符号。没有加载共享库或调用 HIA 内核。

当前宿主是 Linux x86_64、little-endian、64-bit、Python 3.12.16、glibc 2.41；三个 image 都是 ELF64 / ET_DYN / AMD64，只依赖 libc.so.6，所需最高 GLIBC 版本分别为 2.2.5 或 2.14。**这些元数据没有发现平台/ABI 不匹配；当前进程的实际加载和调用仍未验证。** 它们是经显式指针/长度 ABI 加载的共享库，不是可直接以命令行执行的 HIA assembler。

分支型 Q32 DAG 内核另有真实 Linux 构建与历史资格，原 image 48,544 B，但这次固定公开树中没有找到其独立原二进制，当前也未从 H 读取。不能把已恢复的单路径 Q32 核当作 branching max-DAG。

## 1. 可立即复用的原字节

固定公开快照：fecae7044b85e47298cec53b6eff7e5bd6deded6，tree 7b6ff4dbf87c901af5e1447906e668e9a49e0153。检查的完整 Git tree 共 8955 项，truncated=false；没有依赖浮动 HEAD 下载。

| 组件 | 字节 | 入口 | 当前文件 |
| --- | ---: | --- | --- |
| Q32 路径核 | 31,960 | wspndu_q32_f5 | retrieved/q32_path.so |
| binary64 稀疏词补丁核 | 27,632 | wsp18_patch_f0 | archive_members/hepta_wsp_patch_recovery_complete_5177_v1/target/word_patch.so |
| 离线事务状态机 | 105,536 | wsptxv1_f4 | archive_members/complete_build_artifacts/target/transaction.so |

以上相对路径的共同根为：

/workspace/scratch/51771058d29e/pending_sources/wsp_native_local_inventory_v1

完整 SHA-256：

- q32_path.so：4b1e077d0b13da249beca8ca34aef00d180a2ca3c32b8e5a7b0274ed9d8c5920。
- word_patch.so：a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225。
- transaction.so：5f0530d42120251ff3a884b707240dbe0464204275a920abf911e5bf35877e2c。

Q32 原库为 Git blob a1af74a5766717eda256759b19be6ab79e183534。事务库取自原 ZIP d86e45f0850891c4ac828235a4a8e38d20ed39a7，word_patch 取自原 ZIP 0d3ad3b2aab4ea7371fb6243d0a2b022caa9d300。两包分别 47,268 / 25,781 B，SHA 见 CAPABILITIES.json。所有成员完整读回并核 SHA，未执行包内 outer.py 或任何构建程序。原公开路径可由 [Q32 构建绑定](https://github.com/TrillionniumFoundation/hepta-runtime/blob/fecae7044b85e47298cec53b6eff7e5bd6deded6/examples/wsp_ndu_q32_native/evidence/build_v1/build/BUILD_BINDING.json)、[事务构建绑定](https://github.com/TrillionniumFoundation/hepta-runtime/blob/fecae7044b85e47298cec53b6eff7e5bd6deded6/examples/wsp_native_candidate_transaction/evidence/build_v1/target/BUILD_BINDING.json)、[补丁恢复完成回执](https://github.com/TrillionniumFoundation/hepta-runtime/blob/fecae7044b85e47298cec53b6eff7e5bd6deded6/examples/wsp_native_candidate_transaction/evidence/patch_image_recovery_v1/target/RECOVERY_COMPLETE.json)核对。

## 2. 每项真正能做什么

**Q32 路径核。** 支持 1..512 个事件，按存储整数计算 ties-even 的折扣乘法、即时值相加和上下界 clipping。它不接收 law、行动图或完整 NDU 目标；没有分支求和或 max-action DAG 接口。历史 RESULT 为 PASS、86 次 native 调用，绑定 image 与这次恢复原字节完全相同；这是已有资格记录，不是本轮新运行。[原合同](https://github.com/TrillionniumFoundation/hepta-runtime/blob/fecae7044b85e47298cec53b6eff7e5bd6deded6/examples/wsp_ndu_q32_native/README.md)。

**word_patch。** 按精确 expected-old bits 校验稀疏补丁后写新 binary64 词，并支持同一原语反向恢复；已绑定最大 base 65,536 B、patch 196,608 B、8,192 words。原资格保留 6 次成功调用与 35 个拒绝场景，含拒绝不写输出。它不理解模型 schema、不计算神经元因果依赖、不提取 H、不验证收益，也不提供持久事务或 crash atomicity。[既有事务组件职责](https://github.com/TrillionniumFoundation/hepta-runtime/blob/fecae7044b85e47298cec53b6eff7e5bd6deded6/examples/wsp_native_candidate_transaction/README.zh-CN.md)。

**transaction。** 原生执行阶段/顺序、序列号、17 组 opaque digest 身份比较及三门状态流转：ARTIFACT_READBACK、COMPLETE_FORWARD、FROZEN_OBJECTIVE。它不计算 SHA-256，不证明外部报告真实性；完整模型、价值目标、权限和持久 CAS 仍属已注册宿主。既有 root audit 记录 43 次 controller + 5 次 patch、一次 scoped accept、两次回滚；这些仍是历史结果，本轮没有复跑。[原实际 root audit](https://github.com/TrillionniumFoundation/hepta-runtime/blob/fecae7044b85e47298cec53b6eff7e5bd6deded6/examples/wsp_native_candidate_transaction/real_checkpoint_qualification_v2/evidence/native_v1/ROOT_ACTUAL_AUDIT.json)。

因此可在解除平台准入后复用原生物理词修改、逆向及状态绑定。**不能据此宣称已经具有全 HIA Hepta Neuron forward、隐藏表示抽取、真实 law 证明、全局最优权重规划或新32收益修复能力。**

## 3. HIA 与宿主代码的准确分工

三个原库均绑定 Hepta 编译器 commit 4eb5d1242f49745f5bceb2134e2db5f189952478。生成文本实际以 hia-asm.v1 / hepta.hia.program.v8 开头，存在明确 fn、block、branch、jump、ret；未编造新语法。

装配 API 是 hepta.hia_agent_assembly.assemble_program，随后验证 Core；native API 是 hepta.hia_program_native.emit_program_machine / build_program_machine。该实现由 Python 负责装配、验证和直接 x86 机器码/ELF 发射，产生的目标库是独立 native code。Python api.py 的 ctypes、Python reference.py 的 Fraction oracle、Rust runtime 的既有事务适配器，均不能改称为 HIA 内核。

独立静读确认：新 object 发射无需外部 C/Rust 编译或汇编器；新 shared image 需要经 target 检查的 GNU ld 或 C linker driver，默认 cc，gcc 不是唯一选择。这里不需要执行该链，因为三个原 image 已恢复。当前已观察 /usr/bin/gcc、cc、ld、readelf 存在，但没有运行 gcc/cc/ld、没有导入 compiler 或创建新 object。主源 [hia_program_native.py](
https://github.com/TrillionniumFoundation/Hepta/blob/4eb5d1242f49745f5bceb2134e2db5f189952478/hepta/hia_program_native.py
) 的 SHA 为 df9b5dd322ff0d4fa896704fcba042ced1fa4361d52fa335bf2411bab1b3a05b；这是一份源码身份，不单独证明整个 compiler closure。

已恢复 Q32 HIA 源实际使用：bit.and/or、bool.and/or、buffer.len/load/store、call、compare.eq/gt/lt/ne、const、int.add.wrap、int.cast、int.mul.wrap、int.shl.checked、int.shr.checked、int.sub.wrap、select。补丁/事务另使用 buffer.copy_range、int.div.checked、int.rem.checked 与额外比较。完整冻结 backend 支持表见 CAPABILITIES.json；“backend 支持”不代表每个内核都实现该功能。

## 4. 分支 DAG 的精确缺口

原 q32_branch_dag.so 为 ELF64 ET_DYN x86_64，SHA 318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5，入口 wspndu_q32dag_f10。它覆盖最多 1,024 state、4,096 action、8,192 edge，按 forward topological successors、合法动作 mask 和 first legal tie 求 Q32 max-DAG。原 COMPLETE 绑定 78 次 native / 66 次 Fraction 参考资格，随后 retained 图应用是另有范围的历史工作。[BUILD](https://github.com/TrillionniumFoundation/hepta-runtime/blob/fecae7044b85e47298cec53b6eff7e5bd6deded6/examples/wsp_ndu_q32_branch_dag/build_dispatch_v1/evidence/BUILD.json)、[COMPLETE](https://github.com/TrillionniumFoundation/hepta-runtime/blob/fecae7044b85e47298cec53b6eff7e5bd6deded6/examples/wsp_ndu_q32_branch_dag/evidence/native_qualification_v1/COMPLETE.json)。

其保存路径记录为：

/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1/native_build_v1/q32_branch_dag.so

本轮没有 H 访问，未读这个路径；固定公开 tree 未列出该 .so 或其独立 base64 产物，未全量打开其他无关历史归档，所以结论限定为“本轮尚未定位可直接恢复的公开原字节”，不是整个历史宇宙都不存在。最小解除方式是恢复这唯一 48,544 B 原产物并精确核 SHA，不需要重算图。重发射它即使可不用 Rust，也属于新的 build，当前不授权。

## 5. AGENTS 与只读范围

实际读过 hepta-runtime/AGENTS.md（6,703 B，SHA 130934918e05fcd40153e8261bcdd567ac154f822cc1f58ac46544e119697e0a）：Rust1.95.0、nextest0.9.137，构建/测试/clippy 应在 ssh dev，不在本地；不由代理 git add/commit。本轮没有修改 Rust 或触发这些流程。共享目录只恢复了 56 个 Runtime 文件，无 .git、target、bin 或本地 pinned compiler checkout，不能给它虚构一个本地 HEAD。

导入前对六个已知任务目录做有限 metadata 扫描，共 821 个文件，未发现可执行 mode、.so/.elf 等候选。排除了凭据与 private 目录，不跟随目录 symlink；没有扫描整机。随后从固定公开 Git 恢复上述产物，因此“导入前无本地产物”与“现已取得三个库”是不同时间状态。

## 6. 最小后续验证

NEXT_VALIDATION_DRAFT.json 仅建议一次平台 ABI smoke：1 CPU、128 MiB、CPU5s / outer10s、最多 6 次 synthetic native 调用，分别检验补丁/逆向/expected-old 拒绝、一个 Q32 恒等路径、一次合法事务 inspect 和一次乱序拒绝。必须先冻结对应源和公开 packer ABI，再由 root 明确授权；不借此运行旧完整资格、模型、真实图或候选搜索。

当前结果已经闭合“是否必须新 Rust build 才能有本地 native 组件”的问题：**不必，三个原库已在任务目录且身份吻合。** branching DAG 原 image、真实表示依赖及完整目标 verifier 仍各自保留为明确缺口。

本轮 H=0，安装=0，build=0，HIA native call=0，model/LP/QP/DP/NPZ/训练=0，checkpoint 参数读取=0，ref 更新=0。readelf 是文件元数据工具，不是调用被检查的 native kernel。
