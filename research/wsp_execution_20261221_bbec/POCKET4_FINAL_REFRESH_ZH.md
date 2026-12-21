# Pocket4 最后一次轻量只读复核

观察区间为纽约时间 **2026-12-21 13:17:59至13:22:15**。控制器、进程和readiness分别采样，并非同一原子快照。

控制器仍为 `HOLD_NEW_TRAINING_FORWARD_WINDOW`：ADMITTED=0、RUNNING=0、COMPLETED=114、FAILED=2。观察到原有trainer/evaluator两项resource guard，以及source-readiness、resident-feed、shadow-source模块；匹配进程清单未见已标识的梯度训练worker。

本次控制器只报告 `TRAINING_AND_FORWARD_WINDOW_DO_NOT_FIT`。早前 `HOST_FULL_MEMORY_PSI_PRESSURE` 不再出现在当前阻塞列表；这是本次资源采样变化，不能据此保证它永久消失。

候选及adapter身份没有变化：adapter仍为9,988字节，SHA256 `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`。候选仍为 `REQUIRES_INDEPENDENT_FUTURE_EVALUATION`，注册仍为 `NO_FORWARD_TRIAL`，未来观察数为0。

readiness仍为 `HOLD_NEW_FUSION_WINDOW`：24个窗口不可用、0个可用。状态中最近已验证报价尾时刻仍为 **2026-11-03 23:59:12.990纽约时间**，与早前审计一致。此次source验证时刻为 **2026-12-21T13:19:01.332000-05:00**；`source_revalidation_pending=true`，未额外扫描原始行情文件。原因仍包括完整历史跨度不足、最新权威报价不新鲜、端点与路径覆盖不足。

3个只读探针job均成功。未打开或完整hash大base，未触发训练、切换权重或交易。私有证据保留确切状态入口、候选训练job、探针job、原始观察及文件身份；公开JSON去除主机路径。
