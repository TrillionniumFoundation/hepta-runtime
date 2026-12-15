# Fresh32 resource-v2 QUALIFY 运输独立窄审

结论：**PASS_STATIC_NARROW_TRANSPORT_ACTUAL_REVIEW_PENDING**。已逐字读取并核验 manifest `6b168185e880344a02ae005bc240fffddb88e1b8` 的全部 14 文件（368,713 B），没有执行其中代码。SOURCE_CARRIER 的 31 个成员与已独审的 resource-v2 活动源逐字一致；3 个 stage 目标与 carrier、request 内嵌 stage_only.py 逐字一致。

将 AUTHOR_SOURCE_REUSE_CHECK 的 16 个唯一字面替换独立应用到原 wrapper `2421d6eba6f6f181d6f857a9d0badbacd08818b0` 后，完整重建出新 `cloud_qualify.py`（12,554 B，SHA256 `5ec5d2211f54843f49bd4def05321d47f03f947eb32b40b1f45762ecc8dcd09c`）。这次没有伪装成旧资格重放：新 task/key/source directory/seal 明确分开，旧 18 PASS 保留为历史。

## 确认的接线

- stage_only.py 只校验已固定解释器与已安装 managed entry，创建独立目录，写 3 个已绑定文本；没有 plan、provider 或资格调用。
- 正式 plan 使用既有 folded release、qiqian/Colab/CPU、600 秒 managed timeout；source 与 private-input-manifest 路径、单份 147,168 B carrier 的 SHA 贯通。H execute 900 秒是本地控制 RPC 的等待上限，不是把 Colab 科学 timeout 扩大到 900。
- cloud wrapper 核既有 managed OWNER 的 schema、task、account identity、remote_root、唯一 source 文件和实际 job cwd。解释器明确要求已有 CPython 3.13.18 ELF，CPU 固定 0。
- 先在内存记录继承 AS/CPU/FSIZE、affinity 和 statvfs，再设置 wrapper 自己的较小限制。新的 18 项资格仍由原 owner → run_once → qualify 链执行；新 seal 和协议贯通。20 个 AST 解析是计划中的 source 元数据检查，不是本次独审已经执行。
- wrapper 删除了 NumPy/threadpoolctl import；NUMERIC_METADATA 明示 NOT_OBSERVED_IN_THIS_QUALIFICATION。request 的 numerical_contract 为 null 仅属于纯 QUALIFY，后续 FREEZE 不能把它当数值目标。
- 原 owner 单 child、超时 kill/reap 和同 seal 检查保持不变。成功需 nested owner reaped/exit0、原 COMPLETE/RESULTS、18 checks 和同 seal，随后仅打包原文件；没有自动 FREEZE、ENTROPY 或 EVALUATE。

## 必须保留的限定

资源能力字段是观察结果。某个 future-EVALUATE 布尔为 false，不会阻止纯 QUALIFY 自身通过；根节点仍须在 seed 前独立检查这些字段及当前正式请求，并在真正 EVALUATE 租约重新准入。前一租约能力不保证下一租约。

继承资源对象虽然在 lower 操作前构造，真正落盘在后面的 NUMERIC_METADATA。如果早期 setrlimit、源读取或目录创建失败，就不能声称已经保全该观察。wrapper 的 AS/CPU/FSIZE 仍直接设置小值；若未来继承 hard limit 更小，会在主 try/report 之前失败。当前静态通过不把这种可能失败算作通过，也不授权新 key 重试。

wrapper 等待 owner 超时时只 kill/reap 自己的 owner 进程，不能由此推断 nested 科学 child 已结束。代码会保留 finality unknown，archive_safe=false 并禁止并发归档；之后只能协调原 task。正常成功路径有原 owner 的 reaped 证明。最后 fsync、磁盘拒写或外层终止仍可能造成缺失最终回执，不能声称无条件持久化或跨所有进程的总 CPU 保证。

该实现支持下一步由根节点单独派发新 v2 资格；实际成功、全部原 ZIP 成员读回、managed collect/release 和新阶段授权仍待真实结果。本次 H/provider/AST/import/资格/seed/model/DP/native/ref 更新全部为 0。
