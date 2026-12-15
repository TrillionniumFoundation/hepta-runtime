# NumPy 2.3.5 profile probe v3：独立静态审阅

结论：**PASS_STATIC_INHERITED_FSIZE_FIX_WITH_RUNTIME_ADMISSION_PENDING**。v3 消除了 v2 的“无条件把 FSIZE hard 提到 64 MiB”入口错误。源码不提升继承的 soft 或 hard limit；下载写入和 wheel 成员写入都受实际有效 FSIZE 限制。没有发现新的 packet／seal／entry 不一致。此次仅读取不可变源码、计算源码 SHA 和逐行差分，0 H、0下载、0安装、0子进程、0资格、0模型／DP／seed／native、0 ref 更新。

## 独立读取和绑定

- source packet：Runtime blob `7a470d7c8ab6d74e448477b77dc6a29ee616ed77`，46,427 B，SHA `bc21754c1dee1f46a41d6ab469cfa8a8463cc9f73ce25f923706d44be0742c5e`。
- cloud entry：Runtime blob `d42c0be5722f3f8a67688d3ea99f49f346571b76`，10,172 B，SHA `bc4b0cfd1245e4327c7e1f0ba027cc7a6f3c92a2f5bf4bb5e520af68cd89099c`。
- 独立验证 packet 的全部 9 个文件逐字 bytes/SHA，seal 的全部 8 个成员，以及 entry 内 PACKET_PIN、SEAL_PIN 和 v3 schema/任务名。
- v3 protocol 6,358 B／`e6772320ccc529e952af75ed0b2f72f1903cbbb6d2b5e82be80df20c4d4b83b9`；seal 1,175 B／`d5937b528ffc2ab2d690a0185a09ab052f7f97b6277d060a6fd0319cd4ce3a54`。

与已留存 v2 逐字比较，probe_common、三个 upstream profile 文件和 WHEEL_PINS 五件完全不变。业务变更仅在 run_probe 和 wheel_unpack；entry 仅修改 packet/seal、v3 命名/schema 和资源意图字段。原科学 31 件没有在本补丁中修改，probe 仍只调用原 numeric_profile。

## FSIZE 条件证明

设继承 soft/hard 为 s,h，把 RLIM_INFINITY 解释为无穷。新上限：

    e = min(64 MiB, 所有有限的 s,h)

因此 e≤64 MiB，且对每个有限继承值都有 e≤s、e≤h。setrlimit(FSIZE,(e,e)) 不会提升任一继承界。无限值被明确过滤，不会把 RLIM_INFINITY 的平台哨兵 -1 误当负上限。

run_probe 在正式下载之前写 INHERITED_FSIZE，记录原 soft/hard 与有效 soft/hard；成功 RESULTS 也带相同实际值。这不预先假设 guard 给了多大 FSIZE。

download 的有效 cap=min(原 wheel download_cap, 当前有限 soft/hard)。Content-Length 若存在，必须正且不大于 cap；循环在 out.write 前检查累计长度，故不会写入超过 cap 的 wheel 文件。完整 SHA 通过后才建立正式 wheel 名，原 partial 仍保留。

unpack 在任何成员写入前扫描完整 ZIP 目录，每个 regular member 的 file_size≤min(64 MiB, 当前有效 FSIZE)，同时维持原 128 MiB/1 MiB 总展开量、最多 4096 成员、safe namespace、无 symlink/encryption/.pth/.pyc、完整 RECORD 与 CRC 门。因而不会在已知超出有效单文件上限后继续写该成员。

## 资源与语义边界

1. **有效 FSIZE 不保证足够。** 若 e 小于固定 wheel 或其最大 shared library，probe 必须失败，不能换 wheel、绕过 guard、改路由或把系统 NumPy 2.4.6 重新标成 2.3.5。当前源码正确保持这一边界；最终需看本次实际 inherited 值和完整成功 profile。
2. **记录 inherited limits 也受写入条件限制。** e=0、metadata 文件不可写或进程在首次落盘前终止时，不能保证 INHERITED_FSIZE 已保存。失败只能依赖 owner/H 原记录和已有 partial，不应把“先存证”解释为无条件持久保证。
3. **下载 cap 是接受／写入的内容界。** 无 Content-Length 或错误响应时，read(65536) 可先收到一个被拒绝的 chunk，因此 downloaded_bytes 在失败路径最多可超过 cap 一个 64 KiB chunk；代码在写入前拒绝该 chunk。此行为沿自原下载循环，不是 FSIZE 越界，也不能声称网络接收量严格不超过 cap。
4. AS 1 GiB、CPU30/31、accept100/alarm120、owner125+reap5、managed180、Evidence 单件1 MiB／总4 MiB 等保持不变；v3没有处理或授权提升其它 inherited hard limits。若它们不兼容，同样应失败。
5. entry 的正常 wait 返回会核 observed≤125，再核 child COMPLETE 与 acceptance≤100；没有只依靠退出码接纳。异常后现有子进程会按原路径 killpg/reap，部分源与 metadata 保留。此补丁没有更改 managed owner/account/release 或增加 SDK 调用。

## 保持的数值取证范围

Python 3.13.18 非 free-threaded ABI 与完整 ELF 硬 pin 不变；官方 NumPy2.3.5、threadpoolctl3.6.0 两个 wheel URL/SHA 不变。-I -S -B 隔离进程只加入 task target 和原 metadata profile 模块路径；完整 NumPy core 与所有 threadpool 返回 BLAS image 必须属于已验证 wheel 成员，导入后再次核整个 target。

libpython 映射仍允许 0 或1；0 只表示未观察到独立映射，不能据此证明 static linkage。新 profile 仍是 root-observed runtime manifest，不是整个 compute image digest；仍需 root 单独审核与后续运行重现绑定，不能授权 FREEZE／ENTROPY／EVALUATE。

v2 实际失败及其 17 原 ZIP 成员的保全是根端已完成审计，本次没有重新打开或重新审计该失败 ZIP。v3 protocol 保留该失败身份，没有把它改成成功或改记为未执行。

## 结论适用范围

本结论确认所读 v3 源的资源收紧与身份闭包；不预报 wheel 下载成功，不预报实际 guard FSIZE 足够，也不声称新的数值环境已经可用。原18资格不重跑；种子、模型和世界仍为0。
