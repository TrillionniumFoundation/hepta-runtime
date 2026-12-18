# Gamma34 研究消费者：一次真实 MCP 会话通过

冻结协议 `aaed0e5e378da07ca57bdf9c296445b7cc8d8b1de9c8df7bb78da84b03d0d164` 已按唯一键执行一次。实际 `STDIO_RESULT.json` 为 3,688 字节，SHA `37f7d8afac9563cebc2a98e9959f8d803d884487905db9dace84726a14f2b05e`；进程 exit 0，MCP EOF 正常，reader 已退出，没有 signal fallback。

| 路径 | 实际 screen | 实际 head | 实际 argmax | 结果 |
| --- | ---: | ---: | ---: | --- |
| 20 次预算 | 18 | 1 | 1 | 完整固定 D 策略符合冻结参考 |
| 18 次预算 | 18 | 0 | 0 | 得到完整稳定掩码后预算拒绝，原 inverse owner 恢复父版 |
| 0 次预算 | 0 | 0 | 0 | 准备前拒绝，原 inverse owner 恢复父版 |

总计 12 个 tool call；36 次真实 Gamma34 export 覆盖 142,866 行，323 行真正执行新 native head。成功策略其余 71,110 行由本次原生稳定证明保留，完整策略 SHA 为 `551831eb2d9d41cc8b0fbc4ee5cb0ffc98b48ce2457d4ccbf922cbe259cc98d7`。消费者没有读取外部稳定掩码，没有执行 host BigInt/Fraction 稳定比较，也没有重跑旧 dot 整数 oracle。

另有 4 次真实 F32 patch：父版 no-op anchor、固定候选、18 预算逆恢复、0 预算逆恢复。7 个 descriptor 加 4 个 snapshot parser 的 11 次是明确的源码成功分支推导，未使用 OS export tracing，不能与已保存的原生执行回执混写。两个逆恢复产物各自的完整 17,592 字节与父版完全相同，原父版和候选也保持完整字节不变。

错误 profile、错误 generation、调用者指定 kernel、同 key 内容漂移均被拒绝。成功及两个失败的 completed 同 key 重放与原 outcome 完全相等；不新增筛查、head 或逆恢复。进程中断/crash 恢复未做注入实验，仍限于此前静态 owner/journal 审阅。

实际 worker wall 为 18.475503 秒。直接读取的 cgroup `cpu.stat` 为 7.443362 CPU 秒，前后采样差为 7.329089 秒，`memory.peak` 为 403,009,536 字节；不使用终端 systemd 摘要的 13.4M。CPU90 是每进程限制，cgroup 100% 和 240+5 秒另给聚合物理界；没有把它报告为 aggregate CPU90。prepared JSON 为 143,867 字节，policy JSON 为 144,311 字节，均低于原 512 KiB record cap。

新 Actor、价值 DP、optimizer、整数 dot oracle 和编译次数均为 0。原 D planning gate=false、quality_admission=false、production incumbent modified=false。这个结果证明受限研究入口的原生执行、输入/generation 绑定和版本回滚；不证明 NDU 普遍改善、全新分布泛化或整个原 Actor 逐 bit 等价。

全部 190 个原件已在 desktop 稳定读取并逐成员核对，形成 191 成员的 795,347 字节私有 ZIP，SHA `bf25736c6a122a6c73b478d7b9d053033f0a475645fcf0c0d644ba3872776b36`。其中完整 request/journal/checkpoint 产物属于私有归档；93,665,480 字节执行二进制保留远端并以完整 SHA 绑定。最终 Library 交付和 Git 回执另存，传输状态不改变上述科学终态。
