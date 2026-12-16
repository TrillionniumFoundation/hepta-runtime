# F64 原生链：最后两项 Clippy 修复的 v5r2 执行控制

状态：**NOT_RUN**。本包替代未派发的 v5 控制器，不改变已审的两处 Rust 修复、27 个测试、严格 Clippy 参数或原资源上限。原 v4 的 27/27 测试通过和 Clippy 101 两项 lint 保留为实际历史；不能把它们写成本包通过。

## 根节点执行入口

逐字使用 `UNEXECUTED_REQUEST.json`，host 为 `ai395`，唯一 key 为 `wsp-f64-final-two-lint-new27-20261215-5177-v5r2`。新根目录为 `/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v5r2`。OUTER 先核固定 Python、完整 stdin carrier 和三个控制文件，随后仅在目标不存在时写入并调用 owner。未知结果只观察同一 key 和原路径。

## 此次仅修控制层

缓存遍历先逐项计数再排序，后验遍历也有同一上界。复制之前，使用真实文件名、大小及 64 字节十六进制 SHA 占位精确预测规范 JSON 的长度，超过 8 MiB 即停止；实际成品必须与预测长度完全一致。未改源码保留原 mtime，两处修改使用新时间；路径迁移仍可能使 Cargo 失效，只有实际日志能说明 Fresh 数量。

缓存内容在复制时计算源 SHA，再独立整件哈希新目标，因此最多读取两倍缓存字节，不再先整读源后复制。旧 target 不写、不 hardlink、不 clean。最大 8 GiB 缓存并不保证在固定 CPU、磁盘或时间预算内成功；不足时留失败。

2400 秒 owner 和 2460 秒 H 不变。主工作在 2280 秒截止，给回收、771,885,334 字节最终完整 SHA 核验及至多 150,000 项缓存元数据、收据分别预留 40/60/20 秒。先写 RETENTION_PENDING 的 WORK_PHASE_END，再写 REAP_RESULT，才做末尾整核。审计超时转为失败；保留原父 CPU soft 150 秒，并在主工作达到 110 CPU 秒前停止与捕获 SIGXCPU。文件系统或进程强制终止仍可能令最终收据不完整，不能把部分收据当成功。

## 实际检查与剩余范围

本版本只实际完成三个 Python 文本的 AST 解析和源/请求/内嵌 carrier 精确一致性检查。没有导入 owner，没有新增合成控制，没有执行 Rust、H、模型或原生调用。control_common.py 与既有已审 15,829 字节版本完全相同；两处 Rust 改动及其逐字对照由 REVISION 中的独立 core blob 保全。

通过这一资格仍只证明同源独立 crate 的 fmt、build、27 测试及严格 Clippy。A→AXIS1 的四调用还需要后续实际 Mac operator、同账户 Runtime 配置和原件绑定；ModelStore、writer fence、生产注册与模型收益均不能由此次编译资格推出。
