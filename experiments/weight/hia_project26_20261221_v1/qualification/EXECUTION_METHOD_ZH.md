# HIA 26-limb 投影：独立 56 项功能资格执行合同

本合同尚未执行。科学身份为 `wsp601614-hia-project26-56-20261221-v1`；与已经通过的 scalar52 身份、claim 和输出目录分开。新任务仅检查已冻结的宽整数投影实现，不读取模型、实际 all147 数据、策略或 NDU 值，不产生部署候选，也不重跑旧 52 项。

## 1. 已完成的源码准备与本次新工作

原始数学/ABI/9 个 Python 源已独立保全。其 initial SOURCE_READY 如实记录当时 generator=0。随后唯一调用了文本生成器，产出 47,101 字节 `project26.hepta`，SHA256 `eaf05138130ac656ba2b4b8e760afffd774dcdc00f8c96eb235aa45b9e91e4b4`。这次仅生成文本，没有 HIA parse、Core 校验、机器发射、链接、reference、case factory 或 target 调用，原字及准备成本另存 SOURCE_TEXT_EMISSION。冻结执行将直接读取此文本，不再次调用生成器。

新源有 11 个函数、103 个块、504 个类型化操作。其循环和完整宽整数运算没有被当前 live 64-ops 无环单函数 refinement 合同覆盖。数学推导、Core 检查和固定 56 项字节对照各自保留范围；通过本门也不等于所有输入的机器级证明。

## 2. 唯一编译与完整 ABI

编译器复用 Hepta 固定提交 `a2bc7dd6d479ca667098b83bc4c9fcce87e92580` 的 99 个原字源/资源，读取旧隔离 compiler_repo，但不运行旧目标或改动其源码。新协议逐项绑定完整路径、解析后路径、长度、SHA 和私有权限。现有 HEPTA_HIA_* 选择器必须实际不存在；有任一选择器则拒绝，不清除或替换当前安装的 provider。

使用原普通 hosted 路径：1 次 assemble_program；显式 emit_program_machine 1 次；compile_program_machine 内部再发射 1 次。总计 3 次 primitive Core verify、2 次机器发射、1 次 shared 编译。原链接器捕获分支执行一次 --version 和一次共享链接，共 2 个受控链接器进程；version 不记作第二次链接。原独占发布、父存活约束、输出捕获和链接参数不修改。

唯一新编译 profile 是 `hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1`，明确 opt-in `(("wsp_f32_project26",1040),)`。全部公开符号为 `ip_bitlen64`、`ip_pack_positive_grid`、`wsp_f32_project26`；前两个是编译器默认公开的 scalar helpers，本次直接调用为 0。完整 ELF inventory 须且仅列这三个 exports，普通 libc imports 须为 abort、memset。

唯一目标调用为三个借用缓冲区展开的 6 个 u64 参数：input 指针/长度、output 指针/长度、workspace 指针/长度。ctypes 明确指针类型与 u64 长度，返回完整 u64；高 32 位 wrapper status 必须为 0，低 32 位才是 Core 返回。不能用 c_uint32 截断 wrapper 拒绝状态。

目标输入 480 字节，输出 64 字节，workspace 1040 字节。当前用例含 479/481 字节输入、63 字节输出和 1039 字节 workspace 的长度拒绝；都在外部 wrapper 1040 extent 内，因而检查 Core 的精确长度门。没有用无效指针、故意重叠或故障注入触发 wrapper；本门不冒称全面验证 wrapper 的所有状态。

## 3. 固定 56 个新例与独立参考

case factory 在全部 source/host 前置身份通过、唯一编译完成后仅调用一次。固定集合为 16 个跨 limb 借位比值、24 个宽端点/零/子域语义例，以及 16 个输入拒绝例。共有 40 个成功算术例和 16 个无写拒绝例，不基于实测结果追加或重选向量。

独立 reference 每例调用一次，共 56 次。它直接在完整有限 F32 数值 rank 上二分，以 Python 整数交叉乘积比较，不复刻原生 binade/小商路径；总二分比较上限 1,280。它用闭式 bigint 量计算五个 workspace 槽，只有 grid 分支使用一次 bigint divmod，合计上限 40；不模拟原生 limb 进位/借位。全部参考输出先原样保存，再与预先固定的返回码和 rank 区间字面量比较。参考失败时不启动该例 target。

仅成功返回 56 个参考并逐项通过字面检查，才可能完成对应 56 个 target。每次 target 前写入耐久 intent，返回后先完整保存实际页及完整返回，再比较结果。任何错误立即停止后继调用；intent 无 return 的项保留 unknown，不记成完成，也不自动重发。Core1–7 要求输出和 workspace 原字不改；合法范围内不专门制造内部 status8。

## 4. 整页原字与宿主边界

每个例分配 3 个互不重叠的私有匿名 4096 字节页，body 从 offset32 起。全页先填 0xcc，input body 放原 wire，output body 初始为 0xa5，workspace body 为 0x5a。获得地址后将整 input 页 mprotect 为只读；整个同步调用中保持所有页存活。总计 168 个映射、56 次只读保护调用、168 次正常关闭；失败只关闭本次已分配映射，并保留实际计数与关闭错误。

每帧为 64 字节固定头加 3 个完整页，共 12,352 字节。帧头记录 magic、ordinal、3 个 body 长度、page size、offset 和保留零，不保存可重放的指针地址。原始指针/长度另外在逐次日志记录，以检查当次 6-word ABI。

INPUT_FRAMES、REFERENCE_FRAMES、NATIVE_FRAMES 各保留 56 帧，即各 691,712 字节，共 2,075,136 字节。完整 input 页、输出/workspace body 以及所有页内外围字节都比较。不是只比较两个短哨兵，也不以 hash 替代实际页。reference frame 从同次初始页和实际 reference 的两个完整 body 构造。返回后 actual frame 在任何相等断言前写入，从而保留真实失败。

父进程的 saved_frame_check 只读取这些原字，独立构造初始填充页、从参考原记录插入 body、比较完整 expected/native 页，复核 56 个完整 u64、字面区间、所有帧索引/哈希和 180 条预定事件。该步骤没有 reference、native、模型或科学求值。它另外把参考二分/divmod 的实际计数汇总与 worker 结果核对。

## 5. 主机与依赖身份

冻结当前 CPython 3.12.16、Linux x86_64、little endian、LP64、glibc2.41、4096-byte 页和 CPU affinity。python、链接器、libc script/ELF、loader、libffi、_ctypes、mmap 扩展的完整原文件逐 SHA 固定。Python 其余标准库、OS、loader/libc 语义、分配活性、硬件及 ctypes 调用约定仍是显式受信基础，不将该列表说成完整 OS 供应链证明。

全部执行过的 hepta 模块必须在 99-source 清单内，且最终 __file__ 和原字相同。普通 byte-wrapper 路径使用这些既有源；没有选择 native helper/机器计划/自托管后端。实际 import closure 在完成后保存。host buffers 模块只在实际资格时导入，不在准备阶段分配映射或调用 mprotect。

## 6. 资源与完整保全

封套：各进程 CPU soft45/hard46 秒、AS1GiB、每文件4MiB；worker55秒 alarm；父进程观察子树累计 CPU/RSS/输出并以 60 秒执行加收集时间作最终接受门。独立子进程的 PID/start_ticks 和 PPID 关系用于既有正常资源监督。这是采样与 wait4 接受条件，不是声称一个连续硬件计量的全 cgroup 限额。collection 继续使用原父进程限制，不开启第二份预算；终态写入前的 wall 门是观测接受门，不伪称最后三文件写入也有独立硬 wall。

逐文件上限总和 6,793,728 字节；worker 总上限 7MiB。另计 stdout/stderr 各131,072、PROCESS_STARTED 65,536，以及 OUTPUT_MANIFEST/LAUNCH_RESULT/COMPLETION 各262,144，执行目录静态上界为 7,907,840 字节。目录外唯一 claim 另≤65,536，完整执行证据上界 **7,973,376 字节 < 8,388,608**。每个文件上限均≤4MiB；原字页流不依赖压缩率。若日志或任何原件超封套，明确失败并保存已有前缀，不扩大上限或重新运行。

所有文件 create-only；部分 write/fsync 或回读失败使同输出流永久 poison，不续写重试。父进程收集所有已存在原件，包括失败时留下的编译中间件、stdout/stderr、部分记录及页流，并明确缺项/读取失败。普通预算或异常清理只针对本请求实际观察到的子孙，不设计进程终止测试；这里没有 crash-recovery 资格声明。

## 7. 计量与结论

报告固定区分 assembly、显式 emit、包含内部 emit 的 compile、一次 case factory、56 次 reference、56 次 target 计时，保留整体 worker、父进程 wait4、父 CPU、收集 wall 和工具原终态。阶段包含关系不能相加为独立总成本；瞬时 process_time_ns 若为零只表示分辨率不足。宿主页分配、保护、原件 fsync/回读和 JSON 编码纳入整体 worker/父成本，不能写成免费。

本门成功仅表示这 56 个固定输入在本构建/平台上与独立参考及完整页预期一致。它不验证完整 all147 上游来源，不创造候选，不声明 NDU、OOS、生产或当前 live MCP 准入。后续真实输入必须独立绑定，不可拿旧 scalar52 或本固定56替代真实矩阵验收。
