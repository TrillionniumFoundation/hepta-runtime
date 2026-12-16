# Mac 控制器资源适配 v2

本包为可直接审阅、执行的独立 v2 stage + 生成式 qualification 请求；本代理未调用 H、Rust、native 或模型。原 v1 失败与独立资源探针原件已附，不改旧目录或失败历史。

实际问题已定位：CPU(180,900)和FSIZE512MiB接受；同一Python3.9对子进程AS(512MiB,2GiB)抛出 ValueError。探针所见约415GiB虚拟保留不是RSS物理占用。v2不再设置RLIMIT_AS，保留继承软/硬值并逐字十进制记录。CPU、文件大小、core禁用和wall仍真实设置。H请求仍不添加Mac不支持的cpu_quota_percent或memory_max_bytes。

运行期间有界调用已实用的/bin/ps，只取owner或当前命令进程组的PID/PGID/RSS。最多256进程，stdout32KiB/stderr4KiB、每次wall2秒。每秒采样，stage父512MiB/命令组最多2GiB；qualification父1GiB、build组6GiB，其他命令沿原数字设停止阈值。超阈值、格式错、owner缺失、运行中的childgroup缺失或ps失败均终止原命令并回收。每条命令保存峰值/采样数与明确非硬界声明，/bin/ps前后hash不变。采样不是MemoryMax：间隔峰值、逃逸session未保证，RSS共享页可能重复计入。源码字节操作期间也不声称持续RSS限制。

资格仍是同一25个真实Rust测试、fmt、test build、operator build（不运行）和原all-targets/all-features Clippy -D warnings。为固定1.95调用闭包，本版Clippy直接使用既有已pin cargo-clippy完整路径，第二argv明确clippy，CARGO/RUSTC仍原完整路径；其余flags/源码/原子门不变。

入口 UNEXECUTED_STAGE_REQUEST.json，key wsp-f64-mac-same-source-stage-20261215-5177-v2；成功仅产生新的UNEXECUTED_QUALIFICATION_REQUEST，不自动执行。Git基底、32ZIP/29overlay、11040文件250180870B、完整snapshot、SDK/工具/当前config保护全同原包。新的绝对目录为/Users/qianqi/wsp_f64_native_chain_bridge_20261215_5177_mac_v2。

本地38项source控制已通过：4个Python3.9 AST、12个纯RSS解析case及22项closure/接口关系检查。只抽取need/parse_rss_sample纯函数执行，未导入target模块或调用ps；不能称Mac资格通过。V1_TO_V2.diff与DERIVATION列出全部五核心变化。严格保留UNKNOWN原身份，不重放；构建失败照实保全，继续不产生生产采用。
