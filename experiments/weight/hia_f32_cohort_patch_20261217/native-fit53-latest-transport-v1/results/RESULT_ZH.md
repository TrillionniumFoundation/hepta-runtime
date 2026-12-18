# 最新 Fit53 候选的原生 MCP–HIA 字节交接

本次固定的六次工具调用实际通过。完整 4 张量、4,324 个 F32 字、17,592 字节的 R 文件，经现有 MCP cohort owner 调用固定 HIA F32 内核后，逐字得到最新候选 `932b1783c795956621097a09a788be905522062d5b2371586381810e034eeac2`；再沿原 owner 的逆向编辑和 durable journal 恢复到 R `4fb6dc02dfd1ed5f6c7622efbe61d0d7650dd195fa3d0a356a12c482eb14e429`。

## 固定范围与实际结果

| 项目 | 结果 |
| --- | --- |
| 调用顺序 | cohort patch → inspect → 完整 readback → cohort restore → inspect → 完整 readback |
| 实际工具调用 | 6；一个 MCP session；两个完整 artifact |
| 修改 | 147 字：WAIT 49、READ 49、Belief 49；REPAIR、W1、b1 未改 |
| 精确改动平方范数 | `56967470463514501/147573952589676412928` |
| 范数及冻结上界 | 约 0.019647559523632036；数学上界 1/50，严格有余量 |
| 耗时 | 18.18389732996002 秒 |
| durable job | `1a28700816a-774e-401c`，succeeded / exit 0，输出 complete、durable、terminal confirmed |
| 原件复核 | 远端 70 文件归档；69 个 manifest payload 全部 SHA/长度相符；两份完整 artifact 分别逐字等于候选与 R |
| 新 Actor / 世界 / 质量 episode / planner / gate / 统计 slot | 全部 0 |

五项科学身份绑定的是已曝光 161 世界、322 roots 的原协议、原源码、数据清单、安装依赖与四张量映射。objective 是原科学协议 `202bec78bee62913d845d619fb31fd7c11870f3749053a422d84037f0ea34e91`，没有复用旧 7-WAIT ridge 响应。此次只验证已冻结科学结果的完整软件运输，不重新计算该结果，也不把旧 98 字候选的运输结果套到新候选。

## 实际安装与出处

冻结提交 `a2ea6543f4aaf0cd4bde84f8de07d848ba573d27`；实际 MCP binary SHA `8d5c471ab81d0336337e0ade23628a1b90f4dc5721a6b3d45210ba27ce149ae2`；对应 Rust 路由源码冻结 `d33da477d947d5189f77de1e7fd849eeaa11b234`。HIA kernel SHA `3328b2689f05799479ad4f46ca501cf2d65038ce2d0747432cda6d7f2264420b`、profile SHA `c2ac4c38ae57e9e092d308cedd4d3f39d7a71ea783b12d0bbc9155defdabea56`。

完整 660 文件 Rust 源和固定 52 文件编译器源已保存在前一独立归档 `Hepta_Native_MCP_HIA_Route_20261217.private.tar.gz`（SHA `a08a6580a1fddd403d8419dfaf55162fc595210210330c3e9e0905608fbf960b`，Library ID `libfile_fde3_f-81969ba900bc8191b2405dda082a8e63_8da960a3c0b48191a74898256d846263`）。本包保留本次实际源码、科学身份闭包、完整模型与 artifact、请求/回执/journal 和控制器记录，不重复该大型源包。

## 仍存在的运行边界

本次 session 的实际退出码仍为 **-9**：原客户端 terminate 后的十秒等待没有正常结束，随后 kill，reader 已 join。这里只证明子进程最终已死、读取线程已结束；不能称正常或优雅退出。前一 20-call 的七次相同清理现象保持原记录，生命周期原因须另立最小软件检查处理。

两次 HIA 内核调用是依据实际成功控制路径推得，尚无独立逐调用 instrumentation。完整 dev/release gate 不在本次资格范围内。原 source 与生产配置未改，无生产安装，无模型准入；`software_transport_qualified=true` 与 `model_admission=false` 同时保留。

## 归档核验

远端原归档 SHA `a4fbbe85701f20e96913e8806c05f9ffb9dd72f84db086e6774d52f8c4ed7a25`，362,659 字节。下载全程绑定同一文件 version，六个 chunk 分别复核 SHA，随后复核全文件 SHA。一次中间 chunk 读取的 SSH 通道拒绝经同 version 原 offset 重读补齐，没有重新执行模型或 owner。收集任务的 stdout 完整返回成功，status 查询遇 SSH 错误；不将该查询错误改写为已确认 terminal。真正六次调用任务的 authoritative terminal 成功回执已完整保留。
