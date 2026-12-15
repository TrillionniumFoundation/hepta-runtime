# 最小半径完整问题：未完成的实际执行

唯一请求 wsp-q147-minimum-radius-20261215-5177-v1 已派发。owner 在 4.234514984 秒后回收被管理的 timeout 子进程，其 returncode 为 -9（SIGKILL）；不是一次成功的科学运行。实际输出仅有 STARTED、INPUT_AUDIT、LP_INTENT，共 1,817 字节。没有 solver 返回、RESULTS、精确证书或候选 checkpoint。

输入审计已完成 15,066×49 H 词、原 18,655 行和父 A 的解码。LP_INTENT 是最多一次 solver 调用的意图；它不能证明 h.run 没有进入，也不能证明已经完成。对实际 solver 调用仅可记录 0–1 的区间，不能把中断记成数学不可行。原 fixed-box 与 safe-antichain 负证书保持不变。

终止原因未建立。当前环境没有可用的 cgroup memory 前后观测，因此不将 OOM 当作事实。后续只读 exec 中相同数值进程组 ID 没有成员，但缺少原执行 namespace/start 绑定，这不被当作跨 namespace 的独立退出证明。已知事实是 owner 回收其直接子进程，原 tool session 已结束。

全部原始输出、owner/请求/GO/静态身份记录和空 stdout/stderr 原字节保留。没有重跑此请求或改换 seed/目标。接续可研究旧独审 46 支持行组成的必要约束松弛，以更小模型给 full 问题下界；该松弛的可行点不能冒充完整问题的候选。
