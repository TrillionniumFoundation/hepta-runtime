# 实际 checkpoint 批量权重生成桥：60 次调用预审设计

状态：设计待根代理审查；尚未冻结实现，尚未暂存或执行此桥。已启动的表示审计优先完成；它与本桥不是同一次实验。

## 单一目标和固定数据

仅把已经通过 67 次公共资格的 HIA bulk ELF 接到原四个 CURRENT 的真实 decoder 参数上。生成四个 arm × 三个既有候选，共 12 份完整 FP64 文件。每份 simultaneously 与原 Stage C 以及已完成 scalar bridge 的实际文件逐字相同才算成功。不评测模型能力，不更改 scale，不选择新候选，不训练。

固定 arm 顺序为 original_mean、original_ndu、context_mean、context_ndu。固定 method 顺序为 direct_B、projected_gradient_512、zero_endpoint。k_hex、k_word、精确 k_ratio、候选 generation 全部来自 Stage C 冻结记录，并与 scalar bridge 记录交叉核对；不重新优化 k。

参数布局严格为 speech.decoder.2.weight `[4096,64]`，2,097,152 字节；随后 speech.decoder.2.bias `[4096]`，32,768 字节。每份 2,129,920 字节，即 266,240 个 FP64 little-endian 词。

## 已有依据及不可变绑定

| 依据 | 固定 SHA-256 |
|---|---|
| Stage A 原始输入声明 | `cc359f17811a38507982ac0855e28ac50414eae3479035c84e84ce5fc35d2d60` |
| Stage C 协议 | `14fc2d0369aa4f908f2a2e913b3d25c5cf801fdeb7f29834b31d44aee24c419e` |
| Stage C 真实结果 | `99228ee260d9053a4627190ff0458946155fe0b302feec7f9469aa8d5fd817bf` |
| scalar bridge 原源 | `34ba8715f5aed23be577f79c8e5f3395f297e112b1a9df8347dda0138b51aa3f` |
| scalar bridge 协议 | `f60cf14145560fe9b5b127100c4e27baf5d3a9181f87ddae84681202dec5a330` |
| scalar bridge 真实结果 | `830efc7bb9fba93ba14fdbf382e9cc29639c4e0167ea1388bdcd194aac48abb3` |
| bulk v9 ELF | `e9cd0b073c57d8d5635479d394cc09d83c2836041d39ec7f32664aaf9643915b` |
| bulk Core | `d4b2a46f0c248fabb4cf4bff2906d05a716e578dc5a3acb61c94f5463b413cb8` |
| bulk 公共资格协议 | `ad446a1ac395b759a4c550f988ff829f2aeb4d1730f08be01988b759cab8f84c` |
| bulk 公共资格真实结果 | `0b53da12b96c116328931451d305ca50f37f02a796d591534211c302be05af26` |

四个 CURRENT 的完整文件 SHA、generation、所有 44/48 个张量 shape/dtype/device/raw-byte SHA 沿用 Stage A 和既有 scalar bridge 的原声明。仅从当前原件读取；全部张量均只读并在每 arm 后重新验证。

## 精确 60 次 HIA 调用

每候选固定五块，词区间为 `[0,65536)`、`[65536,131072)`、`[131072,196608)`、`[196608,262144)`、`[262144,266240)`。前四块各 524,288 字节，末块 32,768 字节；最后一块恰为 bias。

总数严格为 12×5=60 次 `weight_f64_scale_buffer` 外部调用，输入词共 3,194,880。不额外调用 scalar admission 或 scalar scale；bulk 自己的两遍 validation/scale 属于同一次 native call。每次返回必须 `ABI=0, Core=1`。

每块从原 CURRENT raw 字节分配一个 live owned source，目标分配独立 owned poison 缓冲；两侧均有至少 32 字节 canary。调用前证实两范围不相交。成功后检查整个 source allocation 未变、全部 canary 未变、完整 target block 与 C 和 scalar bridge 的对应块相同。实际输出文件只拼接 HIA 返回后的 destination bytes，不能从任一参考文件复制。

每块写两条 durable dispatch/return 记录，共 120 条；这是逐 native buffer call 的完整记录。每条记录绑定候选、k 的原始位模式、词区间、原源块 SHA、实际输出块 SHA、状态、canary/源检查与已完成调用数。结果包含每候选 5 调用及全文件 hash、原 CURRENT 来源、C 与 scalar bridge 双重一致标记。

## 载入与复用方式

在现有 ROG Torch 2.9.1+cpu/Python 3.12.3 环境中，仅使用 Torch `weights_only=True` 加载四份 CURRENT。没有 Predictor 实例、forward、backward、optimizer、模型写入或交易动作。

只读按 hash 装入旧 scalar bridge 的通用 `read_exact`、`flatten`、`tensor_bytes`、`Output` 与 cgroup 检查代码；不调用其旧 `native_library` 或 `scale_candidate`。原脚本和原协议保持原样。

新 ELF 使用明确的小型离线 sealed loader：将已核对的 ELF bytes 写入 owned memfd，读回并强制所有 required seals；用 `/proc/self/fd/N` 装载；保持 fd 和 dlopen 引用直到 60 次调用结束；调用当前 runtime 中原封不动的 `native_mapping_identity.py::verify_loaded_symbols`，验证实际入口位于同一 sealed inode 的不可写可执行 mapping，保存它的实际回执。签名只开放一个 buffer 函数。关闭顺序为 dlclose 后 close(fd)。

这个离线 loader 是显式新增桥代码，需要源码审查；不能将它表述为已经直接复用了完整 `_sealed_native_functions` 模块。原公共资格已经使用完整原模块；本桥将复用相同的 sealed-object 与映射身份约束，并保留原 mapping verifier 的完整源码摘要。无需复制完整 compiler 环境，也不降低身份检查为仅凭 pathname 或文件 SHA。

## 独立路径、预算与失败策略

拟定新任务目录为 `/home/qian-qi/ndu-portfolio-ca8ebade3ce1-rust/continuation-20261229/execution/9b72-speech-hia-bulk-bridge-20261230-v1`。输出为其中新的 `output/private/<arm>.<method>.f64le`；原 C、scalar bridge 和表示实验目录均只读，不覆盖现有输出。

使用原已授权 ROG taskset CPU 0，1 CPU quota、nice 15、2 GiB cgroup、180 秒内部截止、210 秒外部截止。固定 4 次 checkpoint load，0 forward，0 梯度；私有完整输出上限 25,559,040 字节，public 结果和日志合计上限 4 MiB。输入总量是既有约 13 MiB CURRENT 加 24 个已存在参考权重文件；不移动大基座、不使用 GPU。

先冻结桥源码、源 verifier、ELF、资格记录、A/C/scalar bridge 记录和 protocol。根独立审查后，仅派发一次尚未提交过的 scientific request。失败保留 partial 输出、实际完成计数和日志，不换候选、不改变块大小、不自动重跑。若管理启动状态未知，沿用正式身份观察/retire，不用新 key 掩盖旧请求。

最终只读回查 12 个文件完整 SHA/长度及真实终态。成功表示批量实际权重接线闭合；模型质量继续引用 Stage C/D 的已观察结果。本桥不增加模型质量证据，不修改 MCP 1024 patch 限额，也不把本机公共资格时间与异机 scalar bridge 相除来宣称加速比。
