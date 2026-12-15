# 原 fixed66 请求退役：实际证据与根节点复核

原请求 `wsp-q32-fixed-label66-20261215-5177-v1` 在 2026-12-15T12:51:05.059470+00:00 进入 `RETIRED_REMOTE_ABSENT`，租约字段为 0。原 Colab adapter 作业已在派发前取消，整数 submit_attempts=0；同账户完整 inventory 在此前 3.794 秒观察到空 assignments。

根节点完成 64 项字节、SHA、身份、历史和回执检查：23 个包内文件一致；原 21 条事件为当前 23 条的完整前缀；effects、receipts、intent、执行信封和账户身份等 16 个字段保持不变；原 stdout 文本与完整 bytes_hex 一致，H 作业成功终态及日志持久化得到独立核对。

这只结束当前有证据支持的本地阻塞状态。没有执行 unassign，没有声明 provider release 成功，没有将最初未知的 TAR PUT 改写为失败或成功；原 close_unstarted 的 FIXED_RUNTIME_NOT_FOUND 保持原样。空 inventory 不是原子全局静止或永久缺席证明。原 request 必须保留且不能重放。

原始回执在私有 HeptaTrader 提交 `b798b2b4ef0e6bf73f7483b1334199fd0c56ebf8` 的 `research/wsp_observable_head_realization_v1/native66_original_retirement_v1/`。安装 21 个隔离文件，旧文件、注册表、provider 和 native 执行计数均为 0。此次退役没有新的分配、上传或科学执行，原 frozen66 科学结果仍待新运输版本的实际运行。
