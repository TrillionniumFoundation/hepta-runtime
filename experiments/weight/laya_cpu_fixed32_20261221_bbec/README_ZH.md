# Pocket4 独立 CPU 数值 epoch：准备交接

**尚未加载模型或执行模型 forward。** 原 32 行、32 NOOP + 32 CYCLE + 2 次重复、完整 base、parent/current adapter、原 norm 与全部状态门保留。新的 CPU epoch 不继承旧 ROCm、552 CPU tail 或 Colab 失败事件的通过状态。

## 冻结方法

当前目录 `prepared_v3`：协议 SHA `d6d773b3d5439b6b9024e6e6d7e95f1039a0d25d1ae33fa8aff265416d39e5d4`，owner 清单 SHA `9287dba62445fac5513bea4a23831a6366b091c7127ed7ecf65fcf47ebd9abb0`，绑定完整文件清单。此前 `prepared_v1`、`prepared_v2` 保留且未执行。

worker SHA `3af66fedb4b34aabff333eb9fcfca1b42ac094075421781879608068ac61a5c8`，完整改动见 `SCIENTIFIC_CORE_DIFF.patch`。原七份模型/布局/指标源码逐字保留，原 loader 使用 `enforce_gpu=False` 支持路径，省去 GPU 转移；保持 CPU FP32，2/1 线程、math SDPA，关闭 MKLDNN 与 MHA fastpath。原 parent→current 恢复顺序、norm、冻结参数、六因子、buffer、eval、无梯度、CPU/NumPy/Python RNG 都检查。GPU RNG 仅在已初始化时读取，不能为了观察初始化；初始化标志与条件快照前后须一致。

设备观察覆盖 `/dev/kfd`、`/dev/dri/*`、`/dev/accel/*`，不以 FD 缺席证明严格 CPU-only 设备访问。原 6175 字节 Landlock/seccomp sandbox 原样复用，未扩展设备 allowlist；在数值导入前施加原网络拒绝与文件隔离，base 和原环境只读。

owner SHA `a422ff2a705128a04697532e639189cee0eb6ff49a6836fc53edb1173e8d839f`。它验证实际 systemd/cgroup 限额、原配置与源码、value priority、viable queue、controller 新状态，在原 heavy lease 前后各做新准入。继承 lease FD，复用原 subreaper/整树回收函数；回收不明时保留 lease，等待本任务有界 unit 清理，绝不杀其他进程或写全局 hold。

launcher 默认只生成 argv；实际执行还需 root 的独立 review receipt 绑定 method、owner、owner manifest。目前没有科学授权 receipt，没有调用执行模式，也没有创建科学 unit。完整 owner/launcher 配置属于私有证据；公开投影不含原始输入、权重或主机路径。

## 资格与失败

纯输入资格：32 行、六份当前因子/四份 parent 因子、两个 slot-first exact-tie case、两个坏输入拒绝全部通过。v2 CPU 0.097889 秒、wall 0.099916 秒，未导入 Torch。

本地首次 owner 资格在第一例前因 `/proc/self/task/2/children` 缺失失败，原失败保留，未修改回收函数来强行通过。随后在 Pocket4 独立任务目录运行 7 个 stdlib 子进程资格，未取 heavy lease、未导入数值包/模型：正常退出、退出 7、超时、优先让位、日志超限、RSS 超限、setsid 孤儿回收均符合预期。owner CPU 0.042685 秒、子进程 CPU 0.095187 秒、wall 1.538207 秒。原回收源码 SHA `e33181ab0820c1b8766c38a8416393468e5a388b79837b4bcdfe555789283db8`。完整 28 项归档为 42073 字节，SHA `855e53068b16d872034d8aeecdeeffcb9a16c8728b451253a1d19ff7bc576b26`，全部 CRC/清单 SHA 已核验。这些结果不代表真实科学 unit 或 Torch 导入已通过资格。

## 环境与最新原准入观察

原环境为 Python 3.14.4、Torch 2.13.0+rocm7.14.0、NumPy 2.4.1、Transformers 5.20.2、tokenizers 0.23.1、huggingface-hub 1.33.0、safetensors 0.8.0、Laya 0.3.28。安装的 Laya 三份源码与原 pin 完全一致。base 五文件存在；643835514 字节模型本轮只 stat，未整文件 hash/加载。正式 loader 使用前仍完整验证，存在和大小不能冒充本轮内容校验。

**2026-12-21 16:20:42 America/New_York** 实际只读调用原 guard：MemAvailable 15023046656 字节，RUNNING=0、ADMITTED=0、viable queue=0、未观察到 heavy lock 持有，Value policy 在窗口外；但 full memory PSI avg60=1.41 超过原 0.1，因而拒绝新重任务。该调用 CPU 0.072794 秒、wall 0.106126 秒，0 lease/模型。这个拒绝和更早低 PSI 观察都不能替代未来启动的全新准入。

## 完整 66 次预算与边界

硬墙钟 2100 秒，worker 2040 秒，收尾预留 60 秒；CPUQuota=150%、CPUWeight=10、Nice=15、MemoryMax=4 GiB、MemorySwapMax=0、TasksMax=96。启动需至少 12 GiB MemAvailable，原 8 GiB/PSI/hold/priority 门不变，并有完整预算避开 controller 下一训练。运行时出现新原任务或原 priority/hold/PSI 阻塞，只结束自己的 worker，保留部分结果，不自动重试。

66 次长度和 53626、平方和 44365590，最大 846；模型为 22 层 ModernBERT、hidden 768、intermediate 1152。全部层都按全局 attention 的保守规划式估计约 16.437 万亿 FLOP；10 GFLOP/s 是事前预算假设，不是实测吞吐或严格时间上界。FP32 参数存储 1287635980 字节，checkpoint 643835514 字节；原 hash 用 16 MiB memoryview 分块，不复制整块 786 MB embedding。库、tokenizer、瞬时激活峰值未实测，4 GiB/2040 秒是失败上限，不是完成保证。

root 完整审阅 owner/launcher 后，仍须实际受限 unit 和现成 Torch 的轻量导入/配置资格、源码预提交、全新原 guard/lease 前后准入，才可授权单次科学运行。当前完整 encoder 诊断仍未关闭。

两个 RTX 依赖准备失败与未执行 v3 继续保存：正式准备合计 wall 1790.520116 秒、可确认 driver+child CPU 67.293740 秒；完整官方 Torch wheel、五个小 wheel、部分 cuBLAS 保留，余下 2947402662 字节不再下载。其他探针/归档成本单独保留，不计为零。

## v3 交叉审查修复

科学协议、数值 worker、原 66 次合同与纯输入资格全部逐字沿用 v2。仅补三项 owner 边界：显式设置并验证 SendSIGKILL=yes；下一训练时间缺失/非整数/非未来均拒绝完整窗口准入；归档前后保存有明确时间范围的 cgroup CPU/内存快照。19 项新纯边界资格通过，CPU 0.094801 秒、wall 0.095046 秒，0 unit/进程/数值包/模型调用。原已实际运行 7 例的 supervise 函数逐字不变，SHA b68090379f30392e04e73a53fe7001a3e2ddaaa301e4859cc715939c1da33f6f。第一次边界资格的 str/Path 夹具失败及原测试源已保留，不计为通过。

独立审查全文 SHA 3e45b07ef6ea46abe8079fb8c682d72fe519f5aae7d240b4469e9963450c82a4；结论只覆盖静态修复和保存的资格，未授权模型执行。最终 unit 的 CPUUsageNSec 必须在终态另收；归档后快照不冒充完整退出成本。下一训练时间 null 的原 controller 语义另作只读审查，当前 v3 仍拒绝未知值。

## 新资源观察（不修改冻结协议）

2026-12-21 16:43:09 America/New_York 再作原 guard 只读观察：full PSI avg10=0.09、avg60=0.25，仍因原 avg60>0.1 拒绝新重任务；MemAvailable 10296688640 字节，亦低于本 CPU 方案的 12 GiB 启动储备。下一训练时间是有效整数，距观察时刻 1910.597 秒，尚不满足完整 2100 秒窗口。RUNNING/ADMITTED/viable queue 仍为 0。0 lease、0 Torch/模型；CPU 0.084349 秒、wall 0.113811 秒。三个阻断逐项保存，不放宽原门。见 CURRENT_ADMISSION_20261221T214309Z.json；此观察仍不能代替将来实际派发前的新准入。
