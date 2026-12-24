# HIA 共同安全动作过滤器：一次原生资格审阅稿

## 当前状态与边界

本稿是最终运行封套的源审阅材料。输入准备已经单次成功，新的编译、动态加载和原生调用尚未执行。`NATIVE_PROTOCOL_DRAFT.json` 的状态和两项权限均拒绝执行；只有根代理审阅通过、机械冻结实际协议哈希以后，才能提交其中的唯一新 key。准备事件不会重放。

本次把已经保存的共同安全动作集合落实为一个整数/字节程序：旧动作在集合中就保留，否则回到父动作。输入必须保证安全集合包含父动作且是合法动作集合的子集。程序本身检查这些条件，不推导安全集合的来源或效用含义。外部解析风险门、原始动作、七臂已完成过滤结果的来源身份由前一准备阶段逐字绑定。

范围是研究版 `hepta.hia.program.v9` borrowed-byte ABI 的固定输入功能资格。它不等于 live v8 已支持缓冲导出，不是全后端的形式精化证明，不是新的模型收益、参数编辑或生产采纳。本轮 0 模型、0 拟合、0 DP、0 PMF、0 再生成参考答案。

## 已完成准备事件

- ROG H job：`1a29d6b2cde-d253-9b11`，durable exit 0，stdout 661 B，stderr 0，两个流完整且已同步。
- 原 key：`wsp0b80-joint-safe-filter-input-preparation-once-v1`。
- 原协议 SHA256：`321e5fe68572d76d9eb09d6aceca45d31699c1bc92e4f7c7dc6d099f392dfa09`。
- 已封存 8 条轴 × 76,984 状态 = 615,872 条真实记录、32 个合成用例；共 40 次独立参考函数，七臂均与原 gold 动作逐字一致。
- 实际准备 CPU 1.965724 秒、墙钟 2.346133500 秒、RSS 峰值 52,216 KiB；fsync 与摘要 flush 后资源门通过。
- 实际元数据读取 1,163,828 B；源载荷读取 18,293,594 B；解压 133,351,147 B；输出 5,730,162 B。源载荷和解压累计没有超过原 256 MiB 上限。
- 该阶段 0 编译器导入、0 编译、0 原生调用。这里的 40 次参考成本与下一阶段原生成本分别报告。

原始回执保存在 `PREPARATION_H_TERMINAL_RECOVERY_RAW.json`。`prepared_inputs/RESULT.json` 为 1,345 B，SHA256 `5d979b5b41cf4d45c73dc585b2a95d731f045b2cf90175a1623eaddf68b456bc`。完整输出 manifest 为 11,858 B，SHA256 `15a2c7c8ecedebfb2a7ecf868a8cc13be84d8b9c876d3d408c32e46e9f8f383a`。

## 源与入口

运行目录固定为 ROG `/home/REDACTED_OPERATOR/wsp0b80-hia-joint-safe-filter-v1`。四份新运行源分别承担：

| 文件 | 责任 |
|---|---|
| `run_qualification.py` | 许可、单次 claim、主机和输入身份、资源限制、固定顺序、终末验收 |
| `qualification_io.py` | 有界完整读、写前总量预留、O_EXCL 工件与 fsync |
| `qualification_build.py` | 52 文件闭包、一次 assembly/emit/link、编译入口计数 |
| `native_filter.py` | 明确加载权限、fd 绑定 ELF、非重叠 mmap、40 次原生及完整页核验 |

`prepare_native_review.py` 只读取元数据、做 AST parse 和生成本审阅协议，未导入四运行源、编译器、参考函数或 HIA 生成器。准确调用清单是 `CALL_TABLE_FROZEN.json`，保持原 `CASES_FROZEN.json` 的 40 项次序和预期，不扩展测试。

已生成 HIA 源 `prepared_inputs/joint_safe_filter.hia` 为 10,792 B，SHA256 `04ebf06296c30eb70daf68cf7472e898a63142db0ae4a70c6d829e1a71f37132`。本体 2 遍：先完整验证所有记录，随后才允许写输出；失败返回首个无效记录的位置和原因，并保持整个输出原字。

## ABI 与别名条件

调用为 SysV AMD64 `(read_ptr, u64, write_ptr, u64) -> u32`。测试端以 u64 读取整个返回寄存器，要求高 32 位为零。

输入/输出必须是同步调用期间存活的、正确长度的、完全不重叠的内存。输入不可并发修改，输出由本调用独占。实际 harness 分别申请两个匿名 mmap，检查完整地址区间不相交，并对输入整个映射执行 `mprotect(PROT_READ)`；两个映射保持到本次原生返回及原字核验结束才关闭。每个 body 前后保留 canary，并保存整个映射的调用前后字节。

HIA 数字边界检查并不能证明裸指针 provenance、存活性或任意别名安全。允许任意重叠 raw pointer 的调用**不在本次资格范围**；两遍结构本身不足以替代这个前提。无需为本次固定 ABI 增加重叠测试。

输入头 64 B，记录 4 B，`1 <= N <= 131072`，实际长度严格为 `64+4N`。输出严格为 `64+N`。返回 0 表示完成；行拒绝为 `16*(i+1)+code`，header 拒绝为固定码。最大合法行拒绝码小于 2^22。无 fallback 时的 first index 在二进制输出为 u64 最大值，结构化报告转换为 null，避免把该 sentinel 当 JSON 精确浮点数。

## 一次调用预算

| 操作 | 固定数或上限 | 说明 |
|---|---:|---|
| 编译器文件 | 52 | 全部原源哈希；拒绝额外源、symlink 和 `__pycache__` |
| assembly | 1 | 固定已生成 HIA 文本 |
| verifier 入口 | 3 | assembly、emit、compile 内部复核各一次 |
| emitter 入口 | 2 | 显式 emit 及 compile 内部同源重推导 |
| compile 入口 | 1 | 一个新 ELF；不做 Rust 构建 |
| linker 进程 | 2 | 固定 GNU ld `--version` 和一次链接 |
| 用户内核 ELF load | 1 | 明确 operator authority；不是从数学回执推导权限 |
| 用户内核调用 | 40 | 8 真实轴 + 32 固定合成；12 成功、28 拒绝 |
| mmap 创建/关闭 | 80/80 | 每次 2 个；输入 mprotect 40 次 |
| 新参考/模型/优化/DP/PMF | 0 | 只对已封存 expected 字节进行比较 |

`ctypes.CDLL(None)` 是宿主 libc handle，用于 mprotect；编译器/解释器/动态加载器是可信宿主部件。上述 40 次是被资格的 HIA 用户函数调用数，不把 libc 或 Python 内部机器指令包装成这些调用。

## 固定主机与资源

本次使用已准备的同一 ROG 隔离目录、Python `/usr/bin/python3.14` 3.14.4、x86_64 little-endian、4,096 B 页、CPU 0。Python 按路径和版本绑定，不虚称已经逐字固定整套系统库。GNU ld 路径 `/usr/bin/x86_64-linux-gnu-ld.bfd`，1,890,472 B，SHA256 `0dcc0b9181fe2263dc83173d516728c3894eab796e32c498539dcb778ecfe6ad`。

CPU 单进程软/硬 50/55 秒，进程组 H CPUQuota=100%，MemoryMax=512 MiB，每进程 AS=512 MiB，nice=15、NOFILE=128。Python 60 秒定时器覆盖主流程及工件落盘，H 外层 75 秒覆盖进程组；linker 总墙钟 20 秒。完成验收要求 self + 已回收 children CPU <=50 秒。这个 aggregate 50 秒是**完成验收门，不是运行中父子共享硬 CPU 配额**；未回收子进程不包含在当时 RUSAGE_CHILDREN 快照。子进程使用原编译器的 parent-death guard，整个进程组还由 H 超时监督。

单文件写入硬上限 4 MiB，工件写前累计 16 MiB。进入编译器前预留 12 MiB，覆盖临时 object、临时 ELF 和正式发布路径这三个至多 4 MiB 的逻辑文件名；虽然后两者短暂为同一 inode，仍按三份保守预留。编译器返回且临时目录已关闭、ELF 完整核对以后才释放预留并登记实际 ELF 大小。另保留 256 KiB 终末空间。输出目录、其父目录和祖父目录执行 fsync，终末文件自身长度计入总字节。

Harness 完整 pin/readback 的累计读数上限 64 MiB，每次读取 <=4 MiB；计数包括重复输入验证和输出读回。它**不计入**编译器内部对其固定源码/工具的再次哈希，也不等于动态加载器或 OS 的总 I/O 配额。这些内部读的源码和调用入口均单独固定。

路由理由是复用当前已验证 CPU、源闭包、linker 和已保存小输入。没有新 GPU、Rust 构建或云分配，不触原 fee UNKNOWN，不恢复已退役构建路径。

## 成功与失败证据

每次调用前保留输入页/输出初始页；返回后先保存完整前后页、完整返回值和 CALL 记录，再判断等价。失败即停止余下调用，原 key 永不自动重派。当前外部 mask/gold 只作固定输入，不根据原生结果改变任何预期或容差。

成功需 40 次全部返回、12/28 类预期状态准确、全部输入不变、输出整页与 expected+canary 一致、80 映射关闭、所有输入前后原字身份一致。此后写 RESULT、READ_LOG、OUTPUT_MANIFEST、含自身长度的 TERMINAL，fsync，并在最终 stdout flush 后再做一次 CPU/wall/字节门；还必须得到 H 原始 durable exit 0 与完整未截断日志。

TERM 收据与 stdout 有明确采样时点，不把记录它们之前的快照冒充完整进程终末 CPU。最终 flush 后门由 exit code 体现，H 全事件终态另存。Native abort、SIGKILL、宿主故障可能无法进入 Python finally；此时只保存可回收的 partial 和 H 失败，不宣称失败日志一定完整，不自动继续。

即使本次功能资格全过，也只证明固定已保存接口数据可由该 HIA 程序正确过滤。外部风险证书的科学范围、共同 eta、全状态条件以及质量/价格要求保持原结论。
