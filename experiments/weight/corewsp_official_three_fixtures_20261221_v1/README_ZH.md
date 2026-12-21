# CoreWSP 官方三例：18 次构建的实际复现结果

**结果：三个固定官方例子的 AUC 和全 development 模型均精确复现。** 本次在正常 Colab private-inputs-v1 上执行一次固定任务，真实完成 3 次官方 evaluate、18 次 build、15 次 held-out forward、18 次 AUC。三个全 development 模型不仅解码后的结构、前处理和所有权重原字一致，保存的完整 NPZ 容器也分别与官方 network.npz 逐字相同。

来源固定为 `CORE-COgnitive-softwaRE-Labs/corewsp@996acb066e45753a0e597afefd0709a8b194ee98`。37 个官方原文件、原 folds 和三个程序保持原字。本次复现已给出的三个程序，没有重新调用 GPT 生成程序、搜索新候选或训练梯度基线。它闭合的是三个固定例子的可执行复现，不是整篇论文的全部任务，也不是 HeptaTrader 的新质量收益。

## 结果与实际调用

|固定例子|development 行|原/新 mean-fold AUC|原/新 pooled AUC|全量参数/非零|前处理原指标 pre_values|完整 NPZ 原字同一|
|---|---:|---:|---:|---:|---:|---|
|churn_split4|3333|0.9267693756411562|0.9097471665472306|34 / 19|34|是|
|credit-g_split4|667|0.7711130176161062|0.7699785867237687|46 / 46|90|是|
|blood-transfusion-service-center_split4|499|0.750309877955759|0.7466497125165856|210 / 106|55|是|

每例按官方 evaluate 的原顺序执行：五个四折 build 和对应 held-out forward，随后五折 AUC 与 pooled AUC，再做一次全 development build。留出总行数 4499，build 行次总数 22495。官方 mean-fold 归约另有三次；比较的 21 个 AUC 数值包含这些 mean，不能误写成 21 次 AUC 调用。

全部五折、mean 和 pooled AUC 的 F64 字相同。三个全量模型的 34、46、210 个 W/b 字均相同；前处理也做了完整结构与数值比较，不能把它们只描述为这些权重的大小。原 network.check 的 pre_values 是官方自己的计数指标；独立递归数值比较计到 33、90、57 个数值字段，两者计数约定不同，但完整前处理语义和实际保存 NPZ 都相同。预定 `1e-12` 绝对容差也通过；本次结论有更强的实际原字一致性支持。

保存了 18 个完整模型、15 个 fold logits、3 个 OOF 向量，以及每例原 summary 和完整比较。官方只有三个 locked 全量网络被用于模型同一性对照；本报告不声称其余 15 个折模型与未提供的作者折模型作过对照。三个 locked 模型只加载比较，没有增加 forward。原 flags 均为空且相同。

## 时间和资源口径

|实际范围|调用数|CPU 秒|wall 秒|
|---|---:|---:|---:|
|build delegate|18|0.147075858|0.166060080|
|原 run_build，包含上项|18|0.154646822|0.174475875|
|held-out forward|15|0.096680486|0.110846327|
|原 AUC|18|0.002448664|0.008950191|
|模型序列化和回读|18 + 18|0.038620533|0.047058385|
|三个 summary/模型比较|3|0.002967078|0.003290779|
|完整 worker|1|2.228145447|3.238305484|
|同进程 entry|1|2.262848145|3.283168357|
|同进程 source 增量|1|2.306109943|3.372240678|

这些范围有包含关系，不能相加。source 记录的 child process CPU snapshot 为 2.365821529 秒，它不是父进程 wait4 的整个生命周期成本。worker 的 ru_maxrss 为 181688 KiB。普通 Colab 的分配、上传、控制器、完整文件回收和 Agent 源码准备成本不包含在 build 的 0.147 秒中。

实际资源 attestation 确认 CPU soft/hard 45/46 秒、正常父监督 wall 60 秒、AS 1 GiB、FSIZE 每件 4 MiB、NOFILE 64、CORE 0、单 CPU affinity、nice 15；前后实际 BLAS/Arrow 线程限制和选中镜像字节核验通过。这是科学 child 的资源范围，不是聚合 cgroup 内存/CPU 证明。原作者 summary 里的历史计时未拿来做速度倍数比较；包装后的官方 CV timer 包含证据 I/O，本次也没有同预算 SGD 对照。

## 原件、身份和回收

科学 key：`wsp601614-corewsp-official-three-fixtures-20261221-v1`。root 唯一正常 execute 为 `1a2983aca4b-d253-338c`；正常 collect 为 `1a2983d3731-d253-339d`。两控制进程均 exit 0、输出完整，provider 最终 COLLECTED 且 release confirmed，missing artifacts 为空。没有第二次 execute。

17 个物理产物共 279562 B，全部分块版本、chunk SHA 和完整文件 SHA 已核对。6 个分片的实际逻辑载荷共 145929 B，45 个逻辑对象全部重建并逐字回读；18 个模型 NPZ 的成员和 CRC 通过。148 个事件和 51 条实际调用记录独立对得上 18 build、15 forward、18 AUC，所有 build delegate 均记录实际开始和返回。

关键原件：

- scientific RESULT：21779 B，SHA `1ea3dffbd9872ab155ab401a6a85308809adbac54375af6966fd979c223e1620`。
- INDEX：8148 B，SHA `5119be485864929201e9927d9caacd58407f43f7734992097ead7b46a26e83f8`。
- EVENTS：95226 B，SHA `1bd52e4814675e9e2027f19f127afed8c5f9a797320e8031c7fc50b202cdf7c1`。
- 综合字节/元数据验收：2401 B，SHA `fbebb1f0f5f9fb5647f17cb1599e93e3f47c4356b5389db2ae1127574a66c1b1`。
- churn 全量 NPZ：1387 B，SHA `f56969e5a3b047d3844311d9cddcb1c506f1c58833385213be2deb069b76eca1`。
- credit-g 全量 NPZ：3379 B，SHA `dd44cb07ef82178d7b1a5d3c9f925119e48f1b0515fe22f63f264306ef73c54c`。
- blood 全量 NPZ：2093 B，SHA `3f01d73c1152e31a51657e424ad2b2aa67e29531f1b3d4e64908e07dde833569`。

所有完整协议、源码、原输入 ZIP、原 stdout/stderr、正常资源/输入 attestation、模型/分数和 Library 索引一并保全；Git 白名单只发布明确选定的 UTF-8 源码和小结果。原始压缩容器和二进制分数保存在完整私有证据包。

## 失败事实保留

首次控制层 plan 因新 staging manifest 权限为 0660 被正常隐私门拒绝；当时没有 execute。随后仅把该文件收窄到 0600，内容 SHA 不变，再以新的控制层 plan 身份、原科学 request-id 通过普通门。最初拒绝、chmod 原任务及前后 metadata 全部保留。

科学完成后的首次综合元数据读取器把正常 collector 的 `source` 字符串误当字典，触发 TypeError，未写出验收结果；修正为读取实际 `private_input_execution.code_sha256` 后完成只读验收。该失败和最小修正保留，模型、AUC 和构建没有重跑。

## 对当前研究的含义和未闭合范围

本次确认三个公开固定程序可以按原 folds、原数据和原执行语义，无梯度地构造与作者锁定文件相同的模型。完整前处理也属于这种统计构造的输出，不能只看线性层参数。复现路径已有正常 Colab 的实际输入、资源和回收证据，可用于后续明确限定的方法对照。

这里没有证明 GPT 能任意理解或修复 HeptaTrader 的已有 checkpoint，也没有比较三例方法与同算力训练的优劣。它没有改变 Hepta Neuron 的 Belief、Reset、Continuation Q 或 NDU 价值门，没有新增 Hepta 模型收益，没有发布生产权重；这些结论必须继续由各自的固定 checkpoint、实际价值和独立保护集证据支持。
