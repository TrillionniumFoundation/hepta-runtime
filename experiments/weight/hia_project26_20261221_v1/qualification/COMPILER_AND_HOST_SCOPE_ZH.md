# Project26 隔离编译器与主机来源

本次直接复用已逐 Git blob 恢复的 `TrillionniumFoundation/Hepta@a2bc7dd6d479ca667098b83bc4c9fcce87e92580` 99 个文件。COMPILER_CLOSURE_MANIFEST 的 absolute_path 仍指向旧 scalar52 的隔离 compiler_repo；它们是只读编译输入，不是运行旧实验。旧 source、旧 claim、旧输出目录和旧目标 ELF 均不修改或调用。

新 source 位于独立 Project26 目录。宿主封套只选择固定源中已有的普通 v9 borrowed-byte compile 路径；输入 HIA 不声明 exports()，而显式传 foreign_buffer_exports=((wsp_f32_project26,1040),)。没有更换安装的 live provider，也不清除已有环境选择器。发现任何 HEPTA_HIA_* 就拒绝。

hia_native_byte_abi 的原 normalize/emit wrapper 源已完整静读；它要求 immutable Core、1..8 loans、u32 返回，按 loan 展开指针/u64长度并检查 extent、null、address-wrap、涉及 mutbuf 的 alias。借用范围≤1040，这个单次同步调用不转移所有权。caller 仍负责分配活性和独占；本次三个私有映射加只读输入落实该 caller 条件。

目标只使用 buffer.fill 这一 bulk 操作，因此从原发射源码可读到 memset；普通 trap 引入 abort。实际 shared ELF 的 imports 必须恰为二者，exports 恰为两个 scalar helpers 和唯一 target。所有三个 export 均完整保存，但外部 helper 调用为零。

旧 STATIC_IMPORT_FRONTIER_R4 原字仅作为来源解释，不能被重命名为新执行的导入结果。新 worker 结束时对实际每个 hepta.__file__ 逐原字核对并生成 IMPORTED_SOURCE_CLOSURE；任一闭包外导入使资格失败。无需为这项源码准备 import 编译器或预跑 machine emit。

新 HOST_PROFILE_FINAL 仅由标准库元数据观察得到；HOST_LINKER_RUNTIME_FILES 完整绑定 python、ld、libc/loader、libffi、_ctypes 和新增 mmap 扩展。未运行链接器 --version 或 target。正式一次资格才执行原 compiler 的两个受控进程。当前 host 文件及所有运行输入在冻结和执行前后重新逐字核对。

本次功能资格不套用 installed HIA 的 scalar-only 描述或64ops无环 refinement。它是源代码仓库中已有 borrowed-byte 研究 profile 的隔离构建，完整环境/执行成本和有限范围由 EXECUTION_METHOD_ZH.md 单独说明。
