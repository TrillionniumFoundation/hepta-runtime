# 应用目录门禁之后的新元数据上下文

## 可执行范围

本包准备一次新的、独立计费的证据字节恢复与 NOT_READY 提案。新 OUT 固定为 txn_local_adapter_20261214_5177_v2/profile_context_after_application_fence_v1，旧 profile_context_v1 保留为永久门禁。唯一新 H key 为 wsp-local-hia-metadata-after-app-fence-5177-v1。当前 0 dispatch / 0 native / 0 model / 0 solver / 0 DP / 0 build。

这里只复用未变的 adapter/core/wiring 和已执行证据；不调用原 H request、原 runner 或原 RESTORE_PROPOSE。原公开 stdin 包只读一次，抽取其中 39 份依赖文本。旧 source 与旧 request 保持字符串，不执行。新 source、OUT、scope ID、门禁前置、请求与成本独立封存。原 UNKNOWN 任务不能因新上下文成功而改写成成功、失败或退休。

## 门禁硬前置

实际门禁须为修正 UTF-8 argv 的 v2，协议 80922dd4aa1b897a060aedc15edc0f47321d7f832de528419bbf675a82a0d935；应用源 e81a6947… 未改。v1 fence gateway 失败于 SSH 启动之前，其完整源与唯一回执保留。根已实际执行 v2：H job 1a27736f149-10ced-1bd77 succeeded/0，ROG 0.038422648 秒。原失败保留，此成功只具有原应用效果门禁的限定范围。

FENCE_BINDING.json 已从根独立读回的真实 v2 结果物化：1,381 B / c6e67f1a536995dd0ff3e06789adf33c1a775181f44b633eed3ada126dc86e65。它绑定两文件完整 bytes/SHA、父目录和门禁目录的 device/inode/uid/mode，以及源/协议/发布 commit。根实际收据 blob 384c3dae1104feb1d37417e83f613977bedc9131，8,631 B / c858712c7cfa053ae05381cb474be1ac5afe1ce99fac21d445bb7e447390272e。我们仅从该保留收据重核两个完整文本 SHA，没有再执行门禁或远端读取。只校验哈希不能授予权限：信任的是根独立审查并封存的完整新请求及单独 GO；审核收据不是数字签名。

新程序在三个阶段重读这些精确证据：读取旧源包/其他证据前、创建新 OUT 前、最终 propose exec 前。逐组件 O_NOFOLLOW 打开目录，检查 gate 仅有两份记录，核记录之间的完整 SHA 引用、原 job/digest/source/packet/OUT 与全部权限限制。旧 OUT 不写、不删除、不覆盖、不重命名；管理记录不改。

原 job 1a276d4f0d9-10ced-1b637 仍为 UNKNOWN，retirement_unknown / future fence null 仍保留。在固定原 source、持续稳定 parent/path、没有外部删除或替换目录的假设下，成功且保留的门禁排除原业务越过 exclusive mkdir 后的写入与 exec。有限身份读回不能证明没有瞬时同用户恶意替换。这不是 operator retirement、全系统 quiescence 或原先解释器/只读活动成本为零。

## 有界运输与字节恢复

仅两份新 Python：Mac gateway 和 ROG new_context。Mac /usr/bin/python3 经一次 /usr/bin/ssh、固定 rog-ts alias 运行一个 ROG Python；最终以相同 PID exec 已冻结的 prepare_profile.py propose。远端 argv 均为 str，source 严格 UTF-8 decode 后交 shlex.join。没有新增 ROG managed-job/owner 层，没有不受支持的 Mac H CPU/memory 字段。

ROG 固定原 Python3.12 ELF SHA、CPU0、总 CPU30 秒、地址空间256 MiB、默认 SIGALRM 内核墙钟105秒。propose 最长60秒，且包含在该总额内。SSH125秒、必要时自己的子进程回收最多3秒、H150秒。SSH 丢失不证明远端没有执行；远端计时器独立存在。

新增固定读取：旧公开 source packet 338,324 B；最多三次门禁核验/六文件/98,304 B；三个公开不可变 ZIP 合计195,462 B；三个已有私有归档合计3,233,944 B；178完整 ZIP成员身份；14个原 prepared文件恢复合计2,416,460 B。四份保留 patch transcript 只解析元数据 JSON 与十六进制字节；四份 support/plan 元数据重建后必须与原 SHA 完全一致。

检查点 gzip 只作为完整不透明字节复制，不解压检查点 JSON，不解释参数浮点，不解 NPZ，不加载 ctypes/numpy/scipy/torch 或原生镜像。复制 .so 不等于调用。原48 native、新8 host资格及模型/solver/DP均不重跑。恢复/readback文件读上限16 MiB，ZIP成员解压总字节上限8 MiB，新 OUT create-only 逻辑输出上限16 MiB/128文件。物理文件系统日志开销不在逻辑字节承诺内。propose另列15份源/协议、22份proof文件、32 MiB proof上限和1个原运行profile元数据成员。

TRANSPORT_COMPLETE 计数截至恢复和第三次门禁检查完成；其自身与随后 EXEC_INTENT 的两个记录另计。proposal 使用独立读取收据。早期 create-only 写失败或内核终止可能留下没有 FAILURE 的部分目录，不保证所有失败都有程序级收据。EEXIST、任一错误或 UNKNOWN 均保留，不删除、resume、覆盖或自动换 key。

## 机械物化与后续实际步骤

1. 实际 FENCE_BINDING 与 PUBLIC_SOURCE_PACKET 已全部物化并封存，没有运行时身份占位符。程序同时核 protocol 中的完整 binding SHA，以及三阶段实际目录/文件读回。
2. H_REQUEST_TEMPLATE 只替换最后一个 argv 的完整发布 commit 与 stdin 的完整 PUBLIC_SOURCE_PACKET 文本；source、packet SHA、key、env、其他 argv、timeout均不变。保存实际 H request 的 bytes/SHA，根复核并独立 GO 后仅一次 dispatch。
3. 终态后完整读取 FENCE_BINDING、TRANSPORT_COMPLETE、EXEC_INTENT、FEATURE_PIPELINE、OWNER_REGISTRY、REVIEW_REQUIRED、PROFILE_NOT_READY、PROPOSAL_RECEIPT。gateway摘要不能代替这些语义与 typed-NA/完整 pipeline 审核。

本程序必为 NOT_READY，claims_reviewed=false，不激活 profile、不做 admission、不授权 native、更不生产采用。完整语义审核后，下一阶段另冻结并授权 activation/admission 与 pre-COMPLETE 工程失败窗口的 11 controller + 2 patch 请求，核验 native inverse、canonical 与原 gzip 整文件恢复。原生产检查点不替换，COMPLETE 后仅只读检查。该13次资格不包含在本包授权中；本包完成它的实际输入准备，不将准备结果冒充原生集成通过。
