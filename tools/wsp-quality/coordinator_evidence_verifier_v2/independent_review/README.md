# 协调器只读核验 v2：独立复核

针对原 v1 `verify` 的跨 trial 关联缺口，新的单独验证器已补齐所要求的字段连接。它硬绑定原 v1 的 dependency manifest 和五份源，使用已有文件上的共享只读锁，不创建锁、不调用旧写入代码、不加载 native ELF，也不迁移旧工作区。

完整周期要求精确的 workspace / generation / plan、coordinator binding、HIA invocation 与 journal transaction、forward 收据原字节 SHA、inverse 与质量决策的 transaction、两个方向的 payload SHA、CLI_RESULT 的 journal 与两条 receipt 引用，以及六个有序事件。原 forward 的 transaction 确实为 null，再由 HIA binding 接到后来的 journal；新验证器没有错误地要求它在执行前知道 journal ID。`provided_exact_parent(true)` 和 finally 的 `already_parent(false)` 两次恢复均保留。

质量输入无论是 missing、negative 还是自报 passed，都由固定代码分类为 unproved，不能得到接受或晋级。partial / recovered / abandoned 周期明确得到 incomplete 与已保存文件的下界计数，不能因为文件少就补造调用或升级成完整周期。

本次独立复核没有再次调用新验证器。只读其源码和已有资格记录，核对 1 份实际旧周期 CLI 收据、10 份内存 metadata 反例和 2 份 partial 控制；检查专门重绑 forward 哈希后仍因非 null transaction 被拒的记录，避免只验证最外层哈希错误。随后把保存的 unchanged manifest 与当前旧工作区 21 个文件的字节、权限、mtime 比较，并核对 6 个旧源/依赖文件，均一致。没有新 native、模型、世界或故障注入。

独立审查内部 CPU 为 0.003332469 秒，不含解释器启动；它与生产者完整资格进程的成本属于不同工作，不作速度比。结果 `bounded_linkage_gap_closed` 仅表示此次指定的完整证据归属缺口已补齐，不能被解释为模型质量通过、恶意宿主防护、任意机器执行证明或新的断电/崩溃恢复资格。

最终 verifier 为 20004 B，SHA `c2798449185eab18a3c75d5a9650219cc27e6c26e245b98c430abd3c68dea133`；所读资格结果为 2915 B，SHA `1b6d5909668818cf0d7c6c226340024e194b3a649ab410d80e28151504fbd8fe`。本审查不修改原六文件 review；原发现及其修正保持分别可追溯。
