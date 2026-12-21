# Joint196 MCP 规划层：Focused21 实际资格完成

本事件完成了同一冻结 Rust 源码上的 21 项定向软件测试：新增 MCP 适配层 10 项、已资格 host 规划与精确线性检查 11 项，全部通过。它闭合了新适配层与既有 host 规划核心的编译和单元/handler 集成门。实际 JSON-RPC stdio 调度仍需独立资格；本事件没有启动服务器，没有安装 operator registry，也没有执行 HIA、模型、Actor、DP 或参数发布。

结果来自 R3 的原始 TEST_RESULT、stdout、命令回执与外层终态，不是重跑或结果重述产生的新科学证据。原始逐项 stdout 保存在 [TEST_STDOUT.txt](TEST_STDOUT.txt)，机器可读汇总为 [RESULT_PUBLIC.json](RESULT_PUBLIC.json)，全部三次事件成本为 [EXECUTION_ACCOUNTING.json](EXECUTION_ACCOUNTING.json)。

## 实际覆盖

| 范围 | 已执行的检查 |
| --- | --- |
| 请求边界 | 请求 schema 闭合且有长度界；调用者不能提供 ApprovedEvidence、执行参数或任意输入路径 |
| 配置与 registry | operator 固定 pins、production 关闭、重复条目拒绝、证据身份与终态绑定 |
| handler 集成 | 四个注册路由属于 runtime 且只读；禁用 handler 不读写 artifact |
| 计划构造 | 完整文件身份、Q 与 Belief/上游坐标分离、原 owner PatchRequest、逆操作原 subject 绑定 |
| 精确线性算术 | 有理 RHS、次正规字、F64 消去、常数行、tie 与非法坐标 |
| 结果边界 | response 保留实际作用域及 quality_admission=false；线性检查不冒充半径资格 |
| 继承身份 | 冻结 host 核心字节不变；全部 726 源文件及 13 个终态 pins 回读通过 |

测试过滤器为 joint196_，实际运行 21 项，另 2869 项被过滤而未运行；不声称完整 CI 通过。Rust 测试正文报告 0.22 秒，不能拿这个数字代替包含编译的真实事件成本。

## 三次事件及累计成本

| 事件 | 真实终态 | 执行测试数 | Cargo 墙钟秒 | owner/driver 加已回收 child CPU 秒 |
| --- | --- | ---: | ---: | ---: |
| R1 | test-only json! 宏表达式编译错误，exit 101 | 0 | 119.910947813 | 22.071933476 |
| R2 | Cargo 达到固定 360 秒墙钟限制，由本事件监督器终止，exit -9 | 0 | 360.261239758 | 474.518275041 |
| R3 | exit 0，21 passed / 0 failed / 0 ignored | 21 | 201.313714706 | 273.836938534 |
| 累计 | 保留全部失败，不归零 | 21 | 681.485902277 | 770.427147051 |

R2 的 -9 有明确 CARGO_WALL_LIMIT 记录，不能写成 OOM 或断言失败。R3 没有扩大原 360 秒 Cargo 预算，复用了 R2 的同一绝对源码目录、同一 target/cache 和相同 flags；没有复制新的 Rust 工作树。此前依赖为何重编没有被单独证明，报告也不声称所有依赖缓存命中。

R3 driver CPU 为 4.116643534 秒，已回收 child CPU 为 269.720295 秒；两者相加为本事件 273.836938534 秒。child 峰值 RSS 为 5,445,852 KiB，它不是整个 cgroup 同时内存用量。嵌套 worker 与重叠 cgroup CPU 不重复相加。源码/缓存只读检查与交付 I/O 另记，不能当成零成本。

## 冻结身份与执行边界

采用 Rust 1.95.0、原锁文件、离线依赖。精确命令为：

```text
cargo --config profile.dev.package.hepta-runtime.codegen-units=16 --config profile.test.package.hepta-runtime.codegen-units=16 --config profile.dev.package.hepta-runtime.opt-level=0 --config profile.test.package.hepta-runtime.opt-level=0 test --offline --locked --no-default-features --features remote-fs --lib joint196_ -- --test-threads=1
```

| 对象 | SHA-256 |
| --- | --- |
| 726 源文件清单 | 8da355e018647f1c88d3a2b9848e651a3338f3224a2cf0cac446ef39e3b66bb4 |
| R3 冻结协议 | a97a2df290ef47e99c2b3804d031f2222178f96d54fa32c062bd4acb541885ef |
| 继承 driver | c287bf57259e1bc8fdf051fa7dc0a2ff41bf8349fd21fa414afdbc188553c4ac |
| R3 原始 TEST_RESULT | 988e5bbe591f653cebf7e05454c3296df714e6de3189b126285fd9bebdefc060 |
| R3 原始外层终态 | 763ff711282504ba9d34689e8e35a96d021714649be080663b481f1c6aeeeaea |
| R3 逐项 stdout | 70cbca4551f4438318cc53534446be6b89978edf812fe4092506d4ba7c7daac1 |

两份原服务器各为 97,019,344 字节、SHA-256 79bd26cc712240abfb5e77fe0b3029e690e6459648dc02ae17847e95261a3eb5，终态逐字未变。整个事件 main build=0、server start/install=0、actual owner mutation=0、native HIA=0、model/Actor/DP/optimizer=0。旧 optional audit 的未知终态没有被重试。

## 后续资格的准确缺口

这些测试证明冻结软件在这些定向断言上的行为；不证明新四路由已经经过真实 stdio 消息链，也不构成网络原生求解器或模型质量改善证据。下一步应在隔离二进制/进程、固定 operator registry 与固定请求上单独验证真实 JSON-RPC 调度、禁用开关、错误对象及 artifact 无变化，保持线上服务关闭。实际 LP 仍是 host 侧方法；质量准入必须由被绑定的具体设计数据与独立评价决定。

完整私有证据已保存，含全部原源码、协议、R1/R2 失败、R3 终态与日志，授权用户可复核。公开文件只含汇总与安全的原 stdout，不含模型、私有路径、凭据或 Library 定位符。完整包身份见 [DELIVERY_STATUS.json](DELIVERY_STATUS.json)。
