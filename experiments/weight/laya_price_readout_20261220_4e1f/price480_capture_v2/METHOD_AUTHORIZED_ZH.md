# PRICE480 捕获 V2：原方法不变的新独立事件（准备稿）
本事件尚未启动。旧 V1 在 2026-12-20 13:48:26.739 America/New_York 因原 PSI avg60=0.29 >0.1 拒绝，worker_dispatch=0、model_forward=0；旧 job 1a294c896b4-d253-6d6 永久保留，不重用其 key、目录或 unit。

## 唯一科学范围
固定旧 512 PRICE 行中原训练 32 行的补集，原顺序恰好 480 行。它们是已曝光的历史数据；本次扩展诊断不是未来留出集，不创建标签、不重新筛样本。原 32 PRICE +40 ACT 的 72 次 encoder 捕获全部复用。latest candidate 是 8fe51f35…，实际 F32 adapter 全 9988 字节 SHA94a8a227…ee0；这是历史候选，不宣称已经部署的 incumbent。

一次单进程、eval/no_grad、最多 480 次原 encoder/model forward。每行保留原 marker、token/pooled、scorer.1 输入 X、scorer.3 输入 H、PRICE raw logits 与原 ACT 中间量等完整逐字记录；全 480 行均保存，不按正确率筛选。scorer X/H 各为 480×7×768 F32。保留原 9 张量 2,384,908 字节 head snapshot，要求与旧 72 的冻结 snapshot 一致。重放采用同一个已绑定 ROCm、Torch、原 tokenizer/LEGACY 字段顺序及数值镜像；不承诺跨运行 activation 逐字相等。

本次仅 latest94a8 前向。480 行没有原 parent 正确性或 parent_probs，原字段必须 null/unavailable；不能把 latest 预测伪装为 parent 标签。0训练、0梯度、0候选编辑、0HIA、0订单、0晋升。后续离线 head 评价另立协议，不能在本捕获中选择或优化候选。

## 唯一源码差异
四份源逐字不变。capture_support.py 只把 STAGE、OUT、UNIT 三个常量从 v1 改为独立 v2 名称，profile仍原 V1 科学合同，所有门、预算、形状、行数、执行图均不变。纯 AST 审计先将新三常量恢复为原值，整个模块 AST 与旧版相同。SOURCE_RELOCATION_ONLY.diff 与 SOURCE_MANIFEST.json 保存完整证据。

new event key: wsp4e1f-price480-capture-20261220-v2  
new stage: /home/alex/wsp_laya_price480_stage_4e1f_20261220_v2  
new output: /home/alex/wsp_laya_price480_4e1f_20261220_v2  
new unit: wsp-laya-price480-4e1f-20261220-v2.service

## 原门与固定预算
原 heavy-worker lease、manual hold、value priority 和 viable evaluation 优先权全部保留；原 8 GiB/PSI/优先权准入在取得 lease 前后检查；运行中 pump 检查输出、时间和已验证 cgroup 限制，不持续对已加载模型重施新 worker 的 8 GiB 入口条件。原主存阈值 MemAvailable≥8 GiB，full PSI avg10≤1.0、avg60≤0.1。GPU必须gfx1150且可用≥3 GiB。原 source、base、parent/current、输入、9矩阵、数值镜像检查不删减。原失败继续拒绝，不改生产资源门。

systemd unit MemoryMax6 GiB、CPUQuota150%、CPUWeight10、Nice15、TasksMax96、RuntimeMax600s、TimeoutStop15s、KillMode=control-group、Restart=no。worker CPU600/601s、wall540s，GPU虚拟映射不设RLIMIT_AS；worker所在实际unit/cgroup必须验证。最外层原h进程timeout660s。最大整体输出192 MiB（含GPU缓存观察上限128 MiB），日志1 MiB、head snapshot3 MiB，kernel content40 MiB +control2 MiB。所有来源、完整/部分输出和失败成本保留；任何未知启动只调解原身份，不换key重发。

## 当前只读证据与准入边界
READ_ONLY_PREFLIGHT.original.json 来自一次纯stdlib只读观测：2026-12-20 18:04:08.902–18:04:09.192 America/New_York，原资源AST评估通过；MemAvailable9,629,057,024B，PSI avg10/60=0，manual hold不在。121份原部署Python/JSON逐SHA一致，另1份native binary经file_info完整SHA一致；原dataset6,280,109B、parent9572B和base manifest完整SHA一致。基座643,835,514B本次只核元数据及已绑定manifest，未重新读其完整文件体。latest adapter另由file_info完整SHA核验为原94a8…ee0。

这只是准备依据，不是原owner已取得lease/全GPU准入，也不保证之后资源保持不变；完整原检查仍在实际owner之前。新事件当前owner=0、model=0。ROOT_RELEASE.json 已批准本次唯一事件。原 draft 保持未执行历史；固定源码 commit、最终 request 与 14 项 stage 完整 readback、Library 最终 prelaunch 完成后才能启动。

## 当前报价与未来数据分开
控制面仍WAITING_FOR_NEW_MATURE_LABELS，RUNNING=0/ADMITTED=0/COMPLETED=114/FAILED=2。最新历史候选NO_FORWARD_TRIAL、future_observations=0不是性能拒绝。报价采集原进程在运行，但17:59:48.806的当前段QUOTE=0/FAILURE=137，理由SOCKET_CONNECT_FAILED；不因周日常规时段已经打开而声称报价有效。历史480的GPU资源门与原生报价socket可用性是不同条件，本事件不启动或修改生产网关。
