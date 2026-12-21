# 隔离整数投影资格：编译器与主机闭包（准备状态）

本目录不修改系统或 live HIA 安装。编译器从 TrillionniumFoundation/Hepta 的固定提交 a2bc7dd6d479ca667098b83bc4c9fcce87e92580 逐 Git blob 原字恢复；两个目标入口来自已保全的整数投影 v1 源。当前只做文件恢复、SHA/Git blob 校验、Python AST 静态读取与主机元数据观察，没有 import 编译器或参考、没有 Core 验证/机器发射/链接/52项运行。

## 选定普通编译路径

使用主仓库已有普通 Python hosted Core 校验和直接 x86-64 发射器；所有 HEPTA_HIA_* 选择器须实际缺席，再进入已有 native_helpers_scope(None)。这不是重配置现有安装的 provider，也不取消已选择的 helper。若环境已有选择器则拒绝该封套，不能静默清除选择器后冒称同一环境。

99 个当前源与资源覆盖发射器 implementation hash 的固定列表、所有本次普通路径所需的模块顶层导入以及相关源身份注册。未启用的 ARM64、完整 worker/agent、native-helper manifest 分支仍有延迟依赖；本封套不声称为这些模式提供可执行闭包。STATIC_IMPORT_FRONTIER_R4.json 保留全部未解析的延迟引用。hia_host_import.py 的 _module 是被固定模板 replace 的占位符，不是缺失的实际 Python 模块。每个实际导入的 hepta 模块必须在闭包 manifest 中，且 __file__ 指向该隔离源目录；任一额外来源将使资格拒绝。

编译只调用 assemble_program 一次，再调用 emit_program_machine 一次，随后 compile_program_machine 内部重新 emit 一次。总计 1 次 assembly 解析、2 次发射、1 次 shared 链接；普通 primitive v8 路径总 3 次 verify_program（assembly 一次，两次发射各一次），这些属于编译工作，不写成零成本。没有 machine_plan、优化器或 foreign_buffer_exports。

链接器选定绝对 /usr/bin/x86_64-linux-gnu-ld.bfd。原函数会正常执行该工具的一次 --version 和一次 -m elf_x86_64 -shared 链接。version 查询不是第二次链接。沿用原输出捕获、独占目标发布和内容重核，不修改这些机制。

## 主机与结果范围

读取到的当前解释器为 CPython 3.12.16、Linux x86_64、小端、LP64，glibc 2.41。完整原文件 identities 放 HOST_METADATA_INITIAL.json / HOST_LINKER_RUNTIME_FILES.json，最终 request 还将绑定它们。Python标准库、OS/CPU/loader/libc仍属于受信环境；本封套不是完整操作系统供应链证明。

新 .so 应且仅应公开 wsp_div24_u128(4×u64)->u64 和 wsp_f32_project64(5×u64)->u64。4个内部 helper 不增加原生调用。每个实际 u64 返回都完整比较，包括高位拒绝编码。52参考与52目标总次数、逐项执行前意图、完整原字参数/结果、编译日志、全部失败前缀需由将冻结的 runner 保留。

这一步仍不覆盖当前 live64ops无环 refinement。本源有循环和242操作；固定52例与静态数学推导不能改写为一般 Core→机器证明。26-limb一般阈值、全147族原生编译、模型或NDU质量没有因此获得资格。
