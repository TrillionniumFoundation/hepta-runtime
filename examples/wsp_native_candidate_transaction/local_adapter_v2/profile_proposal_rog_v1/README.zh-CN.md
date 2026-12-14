# ROG 只读证据恢复与 NOT_READY profile 提案

## 本次只做什么

这是一段独立、尚未派发的运输与元数据请求。它把已经资格通过的控制器、patch 镜像、原始证据及准备输入逐字恢复到一个新目录，随后在同一 PID 中执行原封不动的 `prepare_profile.py propose`。输出始终是 `NOT_READY`，操作方审阅声明保持 false；没有 activation、effect admission、原生调用或生产采用。

本轮新增的 8 项主机检查已经独立完成，并由提交 `236c8a39f96a5e4ba7d8f47373a1b49a0e33f194` 保全。它们验证合成发布故障窗口。原有三路径真实资格的 48 次调用也是独立历史证据。两者均不重跑；当前预留的 11 次 controller 加 2 次 patch 真实故障窗口仍未授权、未执行。

## 固定身份与执行位置

| 对象 | SHA-256 |
|---|---|
| 原 HIA core 源协议 | `c55cf6aba63e68658d8ce1d742e1e76dd25e329fe40433e8bf5ac2039e4f85ce` |
| 原 checkpoint owner/wiring 协议 | `1c0b64eb20ae3b579c39079d5ed6c07d2c75faa9c3f5c698a0ed3849f4f8361b` |
| 原 INPUT_BINDING | `8b543328a1aba47c4be2b470014fd5d1dc2bff687fc9d53630f09d64518aa881` |
| 不变的 local adapter v2 协议 | `6e409bcbcb8cbf1588c512e2b1b35bea5bbe1859556ad0cc5463fb5557d5a7c4` |
| 原 controller image | `5f0530d42120251ff3a884b707240dbe0464204275a920abf911e5bf35877e2c` |
| 原 patch image | `a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225` |

外层源为 `RESTORE_PROPOSE.py`，20415 字节，SHA `5d3bb46e806634fbe6a76322c5c74691782094f2f955312b610624df5bdd67d1`。metadata 请求为 4299 字节、SHA `a5409310c6c4691a6cee0af8ecc6724495fd8fd0e29587eef16800d59905a037`。公开源码 packet 为 338324 字节、SHA `84b10f1633150e40b5ed0c8ccae16387381225eb17dcef37329626accc14d6fd`。

ROG 固定 Python ELF 仍为 `869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff`。本轮独占目录为：

```
/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/
  txn_local_adapter_20261214_5177_v2/profile_context_v1
```

这只是排版换行，实际路径在请求内为一个完整绝对路径。该目录的唯一 mkdir 是本轮运输的永久 claim；存在即拒绝，不删除、不覆盖、不另找目录重试。adapter 本身继续从先前的 `source_v2` 读取；14 个冻结源文件与 8 项实际结果均在恢复开始前重新核验。

## 输入与恢复过程

公开文本 packet 含 39 个固定文件，共 289216 字节：原 core 的 15 个源文件及协议、3 个 author support、原 wiring 的 15 个源文件及协议、原 INPUT_BINDING，以及 3 份原归档身份清单。这些字节均从提交 `9b77c858af3d2cc2d756ffc93bd40a92f825658c` 取回并核对原 SHA。源码作为数据运输；本阶段不导入或运行这些原模型、求解器、HIA API 或实验程序。

外层只从上述固定提交的三个完整 HTTPS URL 读取公开 ZIP，共 195462 字节：47268 字节 controller build、25781 字节 patch 恢复归档、122413 字节 authority source bundle。每个整包先匹配固定长度和 SHA，拒绝重定向及内容差异，不尝试备用 URL。

另只读取三个已知 ROG 私有整包，共 3233944 字节：

| 整包 | 字节 | 本轮用途 |
|---|---:|---|
| 原 48 次 native 资格归档 | 1438921 | 恢复 3 个完整原 container 与 4 个已返回 patch 的字节 |
| WSP32 当前平台证据 | 606632 | 复制原 Q26 科学执行证据；proposal 仅读取其中一个 runtime JSON |
| 四臂 v4 证据 | 1188391 | 复制原 B35 科学执行证据，保留其原 measurement_complete 状态 |

原 native 归档、controller、patch 和 authority source 四个包均检查精确成员集合，并逐成员核对完整字节数、CRC 与 SHA。合计固定 178 个成员、2605219 个解包后字节。ZIP 解包只是容器字节认证；其中 checkpoint 的内部 gzip 不解压，模型 JSON、NPZ、hidden/value 数组不解析。

四个 patch packet 来自原生资格的保留转录：

| 恢复内容 | 原转录 |
|---|---|
| Q26 forward | `run/private_native/patch_001.json` |
| Q26 inverse | `run/private_native/patch_005.json` |
| B35 forward | `run/private_native/patch_002.json` |
| B35 inverse | `run/private_native/patch_003.json` |

Q26 inverse 来自原 missing-objective 用例，但它与 Q26 接纳用例共享同一母本、同一候选及同一固定 inverse packet SHA。这里仅恢复相同程序字节，不重放该错误用例，也不合并科学判定。代码要求四个原调用均已返回 1568、只读输入未变，随后只对 `patch_before_hex` 做 bytes.fromhex 并匹配既有 packet SHA；不会把这些字节解释成 float 或重新求差。

两份 PLAN 和两份 SUPPORT 仅根据已发布 INPUT_BINDING 的哈希字符串、原索引和固定文字，用原 canonical JSON 格式恢复。所有 4 份元数据必须逐字匹配原 SHA。它们不重新计算或评价参数。最终 14 个 prepared 文件共 2416460 字节，全部匹配原 INPUT_BINDING；后者也保留原始字节。

原 INPUT_BINDING 内的“3 个 checkpoint JSON、588 个 head words”等计数属于旧准备执行，不能算成本轮操作。本轮单独报告新成本：0 checkpoint JSON、0 参数 float 解码、0 head 数值比较。它不执行旧 `prepare_evidence.py`，不生成一份新的 INPUT_BINDING 来冒充原身份。

## metadata proposal 的语义

字节恢复完成后，外层写出仅表示“保留字节已恢复”的 TRANSPORT_COMPLETE，再写 PROPOSAL_EXEC_INTENT，最后用 execve 进入不变的 `prepare_profile.py propose`。TRANSPORT_COMPLETE 中的 proposal_started=false 是 exec 之前的快照；proposal 是否完成必须由它自己的 PROPOSAL_RECEIPT 和原 operator 最终状态共同判定。

原 propose 函数重新读取 15 个 adapter 源/协议文件和 22 个 proof 文件，总 proof 字节上限 32 MiB；只从原 WSP32 ZIP 中打开 `private/RUNTIME_BEFORE.json` 一个元数据成员。提案绑定完整父模型、完整数值特征处理/投影源码、固定两 world 的完整 H 身份、law/objective、原运行 profile 及内容派生的本地 generation。它不重新计算 H，不把当前 Python 主机身份替代原科学执行的 profile。

7 个历史文件和 4 个研究文件已在准备时通过只读工具与原冻结 SHA 匹配；实际 propose 仍须再次核验，先前观察不替代当前文件身份。tokenizer 的 typed NA 只适用于这些具体数值状态推理源码，不能从“没有找到 tokenizer 文件”推出。提案的 review 明确未通过；完整语义仍需要操作方单独审核。

Q26 的科学依据沿用 WSP32 当前平台完整 forward/隐藏表示/固定 law 证据链，保留其与旧 WSP26/WSP28 H 的区别。B35 的原记录继续是四臂测量完成；all-state non-drop 是后来明确冻结的离线重放政策，不能改写为四臂原实验预先注册的 adoption gate。

## 身份、权限和失败边界

最新 private-ci 的索引注销/invalidate 只改变发现索引，不能替代 writer generation fence 或 CNS route retirement。本实现不导入新 private-ci 代码。profile 的 content generation 是保留 snapshot 身份，并非在线 writer fencing；没有 live generation、生产路由或私有 CI final-use 授权的证明。

同样，可信工具调用及预先绑定的字节身份不自动构成一般科学正确性证明。profile 继续显式信任已经审查的原执行者；没有宣称独立重新核算所有状态。权重、pipeline、目标及 owner 身份一致是进入既定离线政策的条件，不能把几个指标填为 PASS 来替代目标证明。

目录和所有新文件采用 create-only，文件与新建父目录 fsync；完整读取会拒绝软/硬链接、错误所有者、变化中的文件或哈希差异。出现错误保留 TRANSPORT_FAILURE、读取账本和原始部分文件；若磁盘本身拒写，H operator 的原日志仍可能是唯一记录，不能保证无条件持久收据。UNKNOWN 时只查原 job 与原 claim，不能换 key 或删除目录。

## 固定预算与后续门

| 阶段 | 预算 |
|---|---|
| 单一运输/exec PID | CPU0，RLIMIT_CPU=30 秒，RLIMIT_AS=256 MiB |
| 运输加 proposal | 内部 alarm 总计不超过 105 秒；H 外部 120 秒 |
| exec 后原 propose | 取 60 秒与剩余总时间的较小值；同 PID、无子进程 |
| 公开 ZIP | 恰 3 个 URL，共 195462 字节，无重试 |
| 原始私有 ZIP | 恰 3 个整包，共 3233944 字节 |
| 成员认证 | 恰 178 个；总解包字节上限 8 MiB |
| 参数程序转录 | 4 份 JSON，仅读取原 hex packet |
| 元数据重建 | 4 份；必须与旧字节 SHA 相同 |
| prepared 恢复 | 14 个原身份文件，不跑原 preparation |
| 新科学/FFI | build、native、模型、solver、DP、训练、checkpoint JSON、tensor float 均为 0 |

H 模板只能在 root 审查、发布和明确 GO 后，将两个槽替换为最终完整 commit 与 exact public packet。实际请求须先保存原文及 SHA，再唯一派发。当前仍未派发。

下一步只有 profile 元数据审核与单独的 READY 激活；READY 仍不授予 effect admission。真实 13 次 native 故障窗口还需要精确请求、绑定的 admission 与另一次明确 GO。这里未注册任何 MCP/server endpoint，没有替换生产 checkpoint 或部署服务。
