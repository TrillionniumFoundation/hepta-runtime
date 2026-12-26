# P641 Rust authority 恢复阶段 q2

## 当前状态和范围

这是 **尚未执行** 的 q2 封存方案。q1 在内核准入完成后、Rust MCP 创建前明确失败。q2 复用原准入，只完成此前未开始的两次 owned 调用：真实原权重字编辑、完整 checkpoint 物化、绑定先前原 Actor 负质量结果、使用实际前向输出做 inverse、完整恢复和只读 close 确认。

原生内核只替换 `u64` 编码；宿主处理 F64 原词半径、gzip 物化与科学结果身份。这里不声明原生 F64 Actor、模型能力提升或生产资格。固定科学候选为 `selected_direct` / `direct_l2_a0.5`，此前 learned 和 independent 两法均有 risk/calls 门失败，因此预期决策是 REJECT 与完整恢复。新增 Actor、fit、质量评价均为 0。

## q1 失败及已用成本

- 原 H 作业 `1a2b27f605d-d253-2f9df`，key `wsp-20261226-e044-p641-rust-v1`：failed / exit 1，output complete、durable，terminal publication confirmed。原协议 SHA `97cdba36ecc9d99c6c3bfed11ca7a123b91f6440f82e031dd4103bd33909d0c2`。
- 确切错误：AST 抽取 `official_snapshot` 定义时漏掉 `OWNERS`、`LEASES`、`CALLS` 三个模块常量。首次 snapshot 早于 socket root、MCP child、open intent 的创建。原源、协议、失败和准入回执均保留。
- 已完成 **2 Core + 2 native admission**，warmup 0；镜像 26,184 B，SHA `bd83215ea0905f93359fb7e15baf168f885566adde67b4cd0627c3a139f2c460`。研究私有槽 generation / epoch 均为 1。
- q1 协调 wall 85.7957754500676 秒、CPU 26.808701042 秒，直接子进程 user 1.432974 秒、system 0.111998 秒；这不是整个进程树峰值或完整总成本的声明。
- 独立只读 H 作业 `1a2b283f93e-d253-2fa5c` succeeded / exit 0 / complete + durable：0 owner、0 owned lease、0 owned call、0 active native lease，所有 HIA requests completed。Rust sessions、controller、jobs、worker_tmp、OPEN_REQUEST、DISPATCH_INTENT 六路径均不存在。
- 只读检查前后 DB / WAL / SHM 的完整字节摘要一致。DB 为 143,360 B、SHA `cb6f31aa48b23f1a105cffc9e5ac47d700832e42fade75536403540084f9800b`，WAL / SHM 无文件；不额外声明 inode 不变。

## 最小修复与准入复用

13 个已发布 worker modules 与 `fe07e799a34d6af1c3c4f9414c079ad546c3685c` 资格包逐字一致。kernel、科学对象、质量门、词支持区、before bits 和 UNKNOWN 合同不变。

1. `rust_route.py` 补精确三个表名常量，并明确增加原 service **唯一 leaf** 的读写路径；没有扩大到父目录。
2. worker entry 只把私有 TMPDIR 改为 q2 输出。解释器、121 依赖清单与验证不变。
3. `reuse_admission.py` 使用只读 immutable SQLite 和完整数据库前像，核原失败终态、原回执、artifact / metadata / measurement、generation、零 owner 和零 lease；不导入 HIA，不创建 service，不编译、不派发进程或 native。
4. `DRIVER.py` 删除新建 service / context / emit / evaluate / adopt 阶段，改为两次只读复用确认；保留实际前向 → 完整物化 → 旧科学拒绝 → 实际输出 inverse → 全 buffer / 全 gzip 恢复。
5. `AUDIT.py` 独立核 issued buffers 和 metadata、checkpoint、原 gzip、owner/lease/call/replay/close，并将全部 HIA requests 和 slot rows 与 q2 前保存的数据库逐项比较。旧 artifact rows 必须不变；新 kinds 只允许 invocation-buffer。

新研究目录为 `/home/qian-qi/hepta-wsp-3b67/native_route_v1/e044_p641_rust_v2`；service 仍是 `e044_p641_rust_v1/run_q1/service`。新阶段只在明确授权的原研究 service 写 owned 记录和 invocation-buffer artifacts，q1 源、协议、准入和失败回执不覆盖。原 owner、slot、Rust open key、`p641-original` request 均仍是此前未使用的身份。

## 依赖资格

`qualify_helper_closure.py` 对全部 8 个抽取定义递归检查 referenced globals，含 `Mcp` 类方法及嵌套作用域，最终没有缺失项。移除新增三常量的 q1 负控恰好得到 CALLS / LEASES / OWNERS；独立代理纯 AST 审查得到同一集合。

7 组显式 fake 功能检查覆盖 Mcp 的 9 方法、configuration、原 client 终态及拒绝、cgroup / CPU、SQLite absent / complete / partial owned tables。Mcp 使用内存假 child、7 JSON-RPC 请求；无真实 subprocess、SSH、Core、native 或 Actor。原 helper 资格和加入唯一旧 service leaf 后绑定最终 route SHA 的第二次资格均保留。它们不冒充真实 Rust 通过。

## 预算与执行纪律

| 项目 | q1 已用 | q2 新增上限 | 累计上限 |
|---|---:|---:|---:|
| Core | 2 | 0 | 2 |
| native admission | 2 | 0 | 2 |
| owned native | 0 | 2 | 2 |
| native 合计 | 2 | 2 | 4 |
| owner | 0 | 1 | 1 |
| 新 Actor / fit / quality | 0 | 0 | 0 |

q2 唯一 key 为 `wsp-20261226-e044-p641-rust-v2`。外层 timeout 300 秒、CPUQuota 100%、MemoryMax 1 GiB、nice 19；内层 alarm 240 秒。worker 独立 CPUQuota 100%、MemoryMax 1 GiB、nice 10、lifetime 180 秒、request 60 秒，实际配置须回读；这些不是总进程树峰值承诺。

复用本轮官方 6 个 CPU cloud readiness：三个 Colab AUTH_KEYRING_LOCKED，三个 Kaggle HTTP_ERROR，0 ready。使用已授权 ROG 原 runtime / 依赖，零依赖安装、零重编译；不声明 GPU 或云科学任务成功。

审查、发布并逐字回读后，再上传、准备、按唯一原 key 执行一次。UNKNOWN 只保留并观察原 H job / Rust request / session / owner / journal，禁止换 key、换 owner、替代 inverse 或替代 close。q2 复用仅因为 q1 已明确失败终态且零 effect 独立证实，不能用于未知执行重放。

## 实际成功判据

原 checkpoint 172,222 B，SHA `da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d`；固定候选 162,022 B，SHA `aceda1cc5d8e85126374beba5f3684babda4ba3c10151e51eb9a104990dc8408`。network 34,592 B，仅允许 147 个 w2 / b2 词变化，其余 4,177 个网络词及全部非 network 字段保持。

真实 Rust MCP / socket 与原 HIA owned lease 的前向输出必须逐字等于声明候选 network，物化为上述完整候选 gzip；inverse 必须消费实际前向输出，再逐字恢复全部 network 和原始完整 gzip。owner closed、lease released、0 pending / active，冷 controller 重放与同 key 异内容拒绝均不得新增 native。独立 AUDIT 再次验证。封存时这些 q2 实际判据仍待执行。
