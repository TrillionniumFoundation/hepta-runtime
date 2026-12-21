# Laya 原始32行：独立 CUDA FP32 诊断准备

**本包尚未启动云端计算。** 固定66次前向的源码、协议和私有组装源已完成纯输入资格；实际执行由root独立审核、发布和调度。本诊断属于新的CUDA数值环境，原Pocket4 ROCm owner、失败记录、资源门和原NOOP等价门均保留不动。

## 固定研究问题

使用已经暴露的原32个PRICE训练行，保留原始token bytes、labels、instruction、state及option完整span。次序固定为32 NOOP、32 CYCLE，然后各重复第一个NOOP/CYCLE一次；不预热、不增加其他排列或样本。两次重复的全部七个F32字段必须逐字一致，否则保留失败。统计单位仍是32行，重复控制不计入paired质量统计。

原 `cycle_layout.py` 和 `cycle_metrics.py` 逐字复制，不改tie规则：先在实际slot中按原始first-argmax选中，再映射回canonical class；不能先inverse logits再对canonical顺序重新argmax。指标只是位置/上下文敏感性描述，没有新holdout、ACT正确性目标或交易含义。旧ROCm与新CUDA的drift由后续本地分析，不能当作原ROCm门通过。

## 源码和权重路径

五个 `laya_cell` 源文件保持原字节。模型加载调用已有的受支持CPU路径 `load_verified_laya(..., enforce_gpu=False)`，再作普通 `.to(cuda)` 转移，包装原 `ResidentDecisionCell`，恢复原scorer-only parent，再恢复当前六factor adapter。该选择建立独立研究owner，没有修改原 `require_pocket4_gpu` 或假称NVIDIA属于原ROCm环境。

由独立stdlib下载子进程从固定Hugging Face revision单次下载manifest指定的五个base文件，driver通过现有child_stage执行同一540秒总deadline并可终止阻塞下载；每个已写chunk保留prefix hash/字节进度，进程结束后driver记录部分文件大小，不冒称完整SHA。逐文件强制原大小和完整SHA；其中权重文件为643,835,514字节。原loader随后再次完整验证manifest。只构建tokenizer供原loader检查vocabulary，不重新tokenize任何输入。所有前向均在CUDA；没有CPU warmup、encoder surrogate、backward、optimizer或新权重编辑。加载既有adapter的两次restoration与研究参数修改分别记账。

原norm gate要求 `within_profile`，阈值不变。所有当前六factor的raw F32 SHA必须与原binding相同。前后核对全部frozen parameters、named buffers、六factor、Torch CPU/all-CUDA RNG、NumPy/Python RNG、eval模式及所有 `.grad is None`。

## 独立数值环境

Colab sunfo，单张T4，FP32；关闭TF32/autocast，要求确定性算法，SDPA仅MATH，关闭MHA fused fastpath及环境中的Torch compile。关闭MHA fastpath是为了不让head绕过所声明的SDPA数学路径；这些设置是新数值环境的一部分，不宣称与原ROCm运算次序逐位一致。

保留provider Torch，先记录其distribution version和module origin；worker用相同distribution API复核版本，运行时 `torch.__version__` 独立原样记录，避免CUDA local suffix造成误拒绝。所有科学代码在新的Python子进程执行，避免Colab kernel预先import的NumPy/Transformers污染目标版本。私有 `pip --target` 顶层版本为transformers5.20.2、tokenizers0.23.1、numpy2.3.5、huggingface-hub1.31.0、safetensors0.8.0、laya0.3.28。resolver先输出wheel SHA，再用锁定hash的 `--no-deps` 安装；Laya独立no-deps，禁止计划安装Torch、CUDA、Triton等provider包。Laya的common/revisions/init还必须匹配留存的三个原始源码hash。所有实际包/设备/精度记录在任何前向前落盘；依赖不满足时保留失败，不升级Torch或自动换GPU。

## 边界、失败和产物

外部上限600秒；driver计算deadline540秒，为最后打包留60秒。每个网络阶段不自动重试，pip显式 `--retries 0`。只运行一个scientific worker，逐forward保存intent、七字段NPZ、receipt和进度。正常Python异常、超时或worker失败后，driver的finally打包已有证据；外部强制杀死driver时无法保证finally执行，不能把残缺状态当作完成。

固定输出为 `Laya_CUDA_Fixed32_Results.private.zip`（最多32MiB）和 `Laya_CUDA_Fixed32_Status.private.json`。zip仅包含证据、输入压缩payload、小adapter及源码/协议，不包含下载base或pip目录。每次调用记录started/returned/complete三个计数，成功必须全为66；完整state gate和repeat gate也必须通过。没有自动重跑。

## 本地纯输入资格

`prepared_v3/PURE_INPUT_QUALIFICATION.json` 重新读取并hash检查原32所需418个留存文件、2,156,206字节；这不替代root之前对完整542文件ZIP的检查。核对32行token/permutation/proof、6个current及4个parent factor、2个exact-tie例和2个坏输入拒绝。未import Torch、未安装依赖、未运行模型或CUDA。

当前协议为 `prepared_v3/PROTOCOL_FROZEN.json`，组装源为 `prepared_v3/cloud_study.private.py`，142,981字节，低于262,144字节上限。`prepared_v1`、`prepared_v2` 和原public目录均保留不动。v2已发布且仅完成无效果的PLANNED，没有运行科学worker或云端forward；root在处理该旧plan的正常取消/到期，本文不授权绕过其reservation。

v3修复两项后续静态检查问题：provider Torch版本改为同一distribution API比较（独立记录运行时版本）；HF下载由driver监督的stdlib子进程执行，避免DNS/redirect/socket阻塞跨过deadline而使finally证据丢失。科学的66次计划、全部原始输入/adapter/模型源、tie规则、数值profile与门均不变。没有云端失败后适应性修改或自动重试。

公开目录包含program body、build script、协议、纯输入资格和assembly receipt，不含原始token或adapter。私有组装源码含真实输入，不能当作公开program body发布。
