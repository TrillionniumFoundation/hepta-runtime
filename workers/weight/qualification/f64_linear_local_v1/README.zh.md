# 独立本地 F64 算术资格：封存与范围

当前状态是 prepared_not_executed：本地接口就绪已核，0 Core、0 HIA native、0 Actor、0 fit。正式190+190资格必须由 root 审阅、发表、完整读回后按 ACTUAL_REQUEST.json 单次执行。

## 为什么独立登记本地主机

ROG q1 因运行器注入 HEPTA_RUNTIME_JOB_ID 而被过宽环境门拒绝，明确终态失败、0 Core/native；原结果与独立零 effect 审计保留。ROG q2 已发表，但启动前健康检查失败，尚未上传/prepare/actual dispatch。本地主机协议一旦获选，未启动的ROG q2必须保持不执行；本地UNKNOWN也不能换回ROG重放。两边不是并行抢跑。

本机 Python 是精确绑定的 CPython3.12.16，ld与CPU/ABI也另行绑定，不冒充ROG3.14.4。原310 Hepta文件（包SHA b704…）及203支持文件逐字恢复；原121依赖中的114文件保持，移除原cp314专属rpds7文件，加入完整非bytecode cp312 rpds2026.6.3的11文件，以及typing-extensions4.16.0的6文件，共131依赖。后者是原referencing0.36.2元数据对Python<3.13明确声明的依赖，不是随意更换原数值实现。

## 已完成的准备

原Library完整archive的634个闭包成员全部逐SHA核验。离线恢复了513源码/support与131新依赖，共33,037,634 bytes，均位于专属/dev/shm根，没有复制Rust旧binary。恢复输入、完整成员映射、source binding及准备回执均保存。

隔离-I -S -B就绪检查导入原HIAAgentService、Session、ToolClient，并校验原95-case workload schema；显式加载整套新依赖后，前后644文件SHA一致，0服务实例/0 Core/0 HIA native。这里rpds是正常CPython扩展依赖，其加载不被冒充HIA数值资格。第一版检查只因诊断代码假设jsonschema已被HIA提前导入而KeyError；原失败保留。V2仅加显式依赖导入后通过，不隐藏第一次结果，也不重复任何数学或模型例。

## 严格保留的算术门

HIA源码、整数模型、独立Fraction oracle、89数值例+6extent例、完整期望buffer SHA、同image两角色、每行四个Core/native观察以及190+190调用上限均不变。合法返回和拒绝均须完整比对。extent例必须是实际native returned 3，不能把ABI拒绝当kernel通过。

有意改变的原运行代码仅为local资源/持久化接线、明确131依赖数量与新host/source binding。SOURCE_COMPARISON.json和HOST_ADAPTER.diff列明变化。未修改任何现有生产worker模块、旧P641事务或科学结果。

## 执行和UNKNOWN

LOCAL_LAUNCH.py在启动子进程前创建唯一private control根并fsync LAUNCH_INTENT；同一个control已存在时不会再创建qualification子进程。记录原PID/start ticks/boot ID，随后只等待该原子进程，持久保存有界stdout/stderr和TERMINAL。来源身份先校验，不修改旧输入。

关键协议、evaluation intent/envelope、完整measurements、native image、结果与cost会同步到workspace的小mirror，累计上限4MiB；源和完整产物在专属tmpfs。若缺少原完成证据或临时目录丢失，保留UNKNOWN并只读原control，不重放、不换主机/key。历史回执不声明任何当前生产状态。

## 资源与成本

单个逻辑CPU affinity固定为0，nice19；POSIX CPU软60/硬65秒、每进程地址空间1GiB、单文件16MiB。主协调器270秒alarm，原native worker仍受20秒限制；supervisor等待300秒及有界kill/drain，总等待预算320秒。子进程继承affinity和limits。这里不宣称aggregate memory cgroup，也不宣称等同ROG的25%CPU配额。原公式和调用预算不改变，但不能以本地速度直接比较ROG速度。

native与Core各最多190次，warmup/owned/Actor/fit均0；前两ROG尝试实际累计0，所以本地执行后的全任务上限仍为190+190。源码/依赖准备、schema-only就绪检查及所有失败另计，不包装成零CPU工作。

完整新证据结束后在/tmp专属目录打包并保存Library；已存原archive可以用精确Library ID、完整SHA及成员映射引用，避免重复近32MiB闭包。不得把接口就绪或成功emit当作native算术通过。当前也没有tanh/sigmoid/BLAS/FMA、完整Actor、一般checkpoint或模型收益主张。
