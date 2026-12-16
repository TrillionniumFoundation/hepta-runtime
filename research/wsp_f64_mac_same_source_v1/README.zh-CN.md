# Mac 同源码原生控制器：待执行包

本包将已冻结的 11,040 个文件、250,180,870 字节重建到实际配置主机 Mac。Rust 实现及 25 个测试不改。Linux 的 25 PASS 与 Clippy 编译器错配失败分别保留；其新 metadata job 当前 UNKNOWN，不能写成成功。

## 两阶段执行

1. 把 767,516 B 原 ZIP 逐字放到 CONFIG.json 的固定输入位置，SHA ed943772096390a2586540e504803bb3350600aa40693d3ba52520130142861f。
2. Root 审核后执行 UNEXECUTED_STAGE_REQUEST.json 一次。它只做固定 Git commit/tree 下载、32 成员/29覆盖验证、全部源 SHA 校验，不运行 Rust。
3. Root 完整读取 STAGE_RESULT 和生成的 UNEXECUTED_QUALIFICATION_REQUEST，连同权威 H 成功终态验证后再单独派发后者。
4. 新 Mac owner 跑 fmt check、真实 crate 构建、精确 25 项、operator 构建不执行、Clippy。失败、缺缓存或资源不足均保留，不安装、不换 key 重试。

## 平台与范围

绑定已观测 CPython 3.9.6、Rust/Clippy 1.95.0 aarch64、Clang 21 的完整镜像。当前配置只哈希保护，不打印、不修改。SDK 仅目录和 xcrun 路径核验，不宣称完整 SDK 或运行中服务 loaded-policy 证明。

stage 主窗口 600s + 收尾20s/H640s。build/test 主窗口2400s + 收尾20s/H2460s；子进程AS最多6GiB、文件512MiB、Cargo单job。Mac H 不使用 Linux CPUQuota/MemoryMax 字段；这些是逐进程限制，不是全进程树聚合内存或硬单CPU保证。

Darwin owner wait direct children并观察原进程组不存在；不声称Linux subreaper或逃逸session回收。固定可信编译工具不建立逃逸session是保留条件。全日志在上限内保全，超限标不完整失败。

原始 source authority 三 JSON 逐字保存。所有输出 create-only。UNKNOWN 只观察原任务，不重放。真正 A→AXIS1 四调用、配置私有副本和 opaque terminal 接线仍为下一单独阶段；本包 native gate/patch/model/DP 调用均为0，不做生产 adoption。
