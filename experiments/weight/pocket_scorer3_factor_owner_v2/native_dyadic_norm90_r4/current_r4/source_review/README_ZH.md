# norm90 r4：文件捕获路径增量独审

本次结论为 **源码通过，可由 Root 另行签发新元数据阶段**。冻结标识为 e257e416c455da60f43fce9bd83ddd8862c766e53a6ad81df0ab9fbab916b82e；科学执行许可仍为 false，r4 实际资格尚未发生。

r3 的整轮失败保留。它已完成 page 的33例、66次VM和66次原生；随后拒绝的是97914字节 merge workload 的 inline UTF-8请求，不是15868字节assembly。r4用正式 source.kind=path 捕获同一内容，不提高原65536字符上限。两canonical文件与原r3保存SDK请求的实际payload逐字相等。

## 核查结果

- 88个冻结文件、90个交付文件全部逐长度和SHA校验；最终freeze和3个修改源还从Git独立读回。
- 原23件材料、两份assembly、63个完整整数oracle、19个不变哨兵拒绝、8个仅丢弃scratch的拒绝政策保持原字。原worker/supervisor保持原字。
- 新Session子类只改变两份精确workload的传输方式。原freeze、import、verify、emit、encoding、evaluate和lease生命周期继续走正式SDK。
- fd相对叶访问例外只允许两顶层冻结文件，验证原capture_path/stable_read的源码、code-shape、module/global、实际父fd、只读flags和叶文件身份。任意相对路径、写入及中间相对目录仍拒绝。
- 元数据阶段新增两次真实artifact捕获及其私有SQL/UUID活动；没有目标context、candidate、compile、VM、native或lease。不能把这些元数据活动叫作零SDK工作或零RNG。
- 本轮完整成功计划仍为180VM+180native+4compile+2acquire/release；r3既有成本不扣除。若r4成功，两轮累计为246VM+246native+6compile+3acquire/release。

仅进行了保存字节比对和10次Python AST解析，没有目标函数或SDK导入执行，没有norm重算、H调用、编译器、VM、原生、模型或新数据实验。STATIC_CLOSURE_RESULT.json对应真实本地exit0；它不是r4科学终态。

SOURCE_PROVENANCE.json中继承的source_only_scope=THIS_R3_REVISION文字标签仍保留原字；source_revision、最终freeze、source_read_scope与路径均明确为r4。本审附注作澄清，不改已冻结源。

实际运行还需要新元数据终态、同一闭包和环境的真实复核、Root单次资格准入，以及完整保存输出和独立产物审计。此结果不升级真实Pocket模型、582个完整矩阵调用、whole-A可行域或交易收益。
