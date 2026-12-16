# 同源 Mac 原生控制器准备

Linux v3和Mac是两项独立资格。已观察的Runtime控制器运行在Mac；Linux测试ELF不能在Mac执行，复制配置到AI395也不能移植SSH身份。本包不读取或输出凭据、不SSH、不编译、不调用模型。

## 可直接审阅的两项请求

UNEXECUTED_MAC_METADATA_REQUEST读取实际配置的固定字节/版本和现有Runtime镜像、Python、Rust1.95/stable Apple-Darwin直接工具链、clang/SDK定位、容量元数据。只运行编译器版本/SDK定位，不构建。配置内容不写进结果；没有从环境变量查找凭据。H的Mac入口不支持LinuxCPUQuota/MemoryMax，因此这些字段明确省略，也不声称Darwin具备Linux affinity/prctl保证。

UNEXECUTED_AI_SOURCE_EXPORT_REQUEST只从现有冻结workspace导出29个差异源（420,029B）以及原snapshot、stage、format三份原件，共32 ZIP成员。29个路径恰覆盖原base overlays、native34 integration和新F64安装的全部声明修改路径，并覆盖完整formatter变化。无需跨主机复制250MB全源码或AI ELF；后续Mac可取公开固定Git commit6ca0a2a6…的浅层原树，应用这29份原字节，最后仍必须核整个11,040文件/250,180,870B snapshot。该全量门保证遗漏或错恢复在编译前拒绝。

## 原生接线边界

原Cargo.toml要求Rust1.95。新F64 Rust代码使用Unix文件与flock接口；这只是静态可行性，不能替代Mac实际编译/25测试。原operator在advance时核CONFIG和自身runner SHA，调用正常config.validate、init_runtime和prepare_durable_stores。opaque terminal仍由crate::native::observe_terminal_output构造，外部工具JSON不被冒充成该类型。

原Mac当前磁盘配置身份和七host允许字段不证明旧服务进程加载了相同字节。未来新operator将显式验证配置副本；只允许在任务私有副本改state_dir，保持其他对象、认证引用和HOME原样。该副本的语义差与全部字节须根审。原config/current/服务注册均不修改。

四调用仍为A→AXIS1，patch→VERIFY→inverse→ROLLBACK，目标gate/patch ELF继续在ROG由正常Runtime执行。BP9不被自动替换。此包没有完成Mac构建、配置复制或任何四调用；MAC_BUILD_PLAN保留具体命令和尚需观察的资源/工具链绑定。
