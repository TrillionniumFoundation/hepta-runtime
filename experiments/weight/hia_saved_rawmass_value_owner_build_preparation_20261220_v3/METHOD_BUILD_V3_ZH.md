# Typed value owner：一次只构建、不运行的独立合同

## 当前状态与恢复范围

本版只准备一次 `cargo test --locked --offline --all-features --lib --no-run`。尚未启动构建，也未运行任何库测试、HIA 参数编辑、模型、Actor 或价值 DP。此前已读的 V2 value consumer 与事务源仍保留原 SHA；新增的是断线后重新写出的 Python 构建监督器。旧未冻结监督器草稿随临时执行器消失，不能把本版称为旧草稿原字恢复。

远端原源准备没有重做：host `desktop`、job `1a2971c1cf8-d253-26fa`、key `wsp601614-real24-value-owner-source-preparation-20261220-v1` 仍为正常 succeeded/exit 0，完整 stdout 728 B、stderr 0 B。723 个源文件的 manifest 是 126,288 B / `f3dcc856971ab335cd66d31bac0e158cb1d5eab5175105ca3fdc337958f5669b`，准备结果 770 B / `08dfd56febeba37e4f76d057eb33696abb47c6021de2451336f38605e849c759`。原 CPU 0.959278136 s、wall 0.9808553657494485 s 保留，不将对账当作再次源准备。原 719 文件与 Git `bf6114fabeaa41f2aadf0911abb9b433fd610c2b` 的全字核对也只取回原 job 的终态和日志。

完整对账原件已在 Library `libfile_fde3_f-be880b16159881918a5e989e4eef2b2b_8da960a3c0b48191a74898256d846263`，14 成员 ZIP 220,118 B / `32ccdee0521d2a35bcf6ee78dc6800b96ffdd07d97b19c335bc2baf714aea7ea`。原 V2 源包 1,895,480 B / `538f9de0d5f0a4adc94ba2477fa70468ecd15132b06507cc2edd5346f76b60de` 已从其原 Library 版本恢复，87 ZIP 成员、86 个内容条目逐 SHA 检查通过。

## 构建对象与隔离

实际构建目录是原源准备的独立 `runtime` 副本，共 723 文件 / 18,497,846 B。它包含 719 文件原基线和已审的 9 文件覆盖，其中功能测试只追加到原 sibling tests 源。库由 `src/lib.rs` 导出，因此使用 `--lib`；不构建并执行 `main` 作为替代，也不以 `--no-run` 冒称测试通过。

十二个生产实现文件按原顺序拼接的 owner implementation SHA 是 `9753638303b3a70c6b32fe4ff6b0eca3f22dd20bf3c45ac35f1613cbc08ff678`。新 owner 必须从创建起绑定该身份，旧 artifact 不因改源自动取得兼容性。功能测试追加源不进入这个生产实现摘要。

沿用原离线 `cargo-home` 与 `target` 缓存，但先取得已经存在的 `mcp-main-build.lock` 非阻塞排他锁；占用时立即失败，不等待或自动重试。没有网络安装或依赖更新。360 个 `.crate` 原档合计 55,199,720 B，来自原 REGISTRY_INPUTS 与三件明确的 EXACT_DEPENDENCY_RECOVERY；本轮只读核对已全部通过。旧 sparse index 可以变化，协议不冒称其逐字固定，也不声称已逐字冻结所有解包依赖源码与全部 target cache。`--locked --offline` 和实际 Cargo 日志共同限定这次构建来源。

预检及后检逐文件核对完整 723 文件、原 manifest/result、360 原档、8 个工具链/解释器/链接器文件、旧安装 MCP、原基线核心文件与原源准备 claim。Cargo 的 2 个硬链接以及两件 Rust/LLVM 库的 2 个硬链接按实际各自 pin 明示；没有将所有源文件的单链接约束放宽。Cargo-home 和当前源码下两种 `.cargo/config` 均必须仍不存在。

本次最终 V3 在未执行 V2 的基础上仅提前 cgroup 起点：claim/alarm 后、完整预检前读取 aggregate CPU/memory，并另保留 Cargo 启动前的 snapshot。由此 cgroup 增量包含预检、Cargo 和后检；最初协议解析与最终元数据序列化仍在 driver CPU 中，不能宣称覆盖整个外层服务的全部成本。旧 V2 源、协议、请求及三件远端 staging 回执完整保留，V2 没有启动。

## 唯一启动、预算和保全

唯一构建 key 保持 `wsp601614-real24-value-owner-lib-test-build-20261220-v1`；此前只是计划，没有已启动构建。当前只读确认 `BUILD_CLAIM_V1.json`、`build_v1` 及 V2 变体全不存在。正式请求通过正常 h `process_start` 发起，须先获得 root 对完整冻结源码、协议和 argv 的准入。

监督器用 create-only claim、输出目录和 `CARGO_INTENT.json`，最多调用一次 Cargo。`Popen` 返回后立即保存其 PID；发生异常时保留已产生的前缀，不换 key 重跑。Cargo 保持独立进程组并安装父进程死亡 SIGKILL；所有异常路径尽量有界回收已知 child。未取得真实 wait4、未收全两个日志 EOF、日志写入失败或存在新增未调和的 cgroup 进程，均不得标记构建通过。

具体封套为 Cargo wall 500 s，杀停后最多 5 s；driver 从 claim 后设置 600 s alarm，外层正常 h process timeout 650 s。systemd cgroup MemoryMax 12 GiB、CPUQuota 200%，child affinity 固定 CPU 0/1，Cargo 及其后继每进程 CPU soft/hard 600/601 s、AS 10 GiB、单文件上限 1 GiB。这里的 CPU soft/hard 是每进程约束，不能误写为整个构建仅耗 600 CPU s。整体成本以实际 cgroup `cpu.stat` 增量、`memory.peak`、Cargo `wait4` 和 driver CPU 分开记录；不能拿 driver CPU 代替编译器及其后继总量。

stdout/stderr 各保存至多 8 MiB，采用管道同步有界收集，记录实际 seen 与 stored。达到上限则杀停一次并保留截断前缀，不能把截断日志解析为完整通过。正常终态要求两个流全部 EOF，且 seen=stored、无写入错误。driver alarm 保持到后检结束；取消 alarm 后仅作有界最终元数据写入，外层 650 s 封套仍在，不能额外承诺 final collection 的独立硬 wall。

全程唯一的 Cargo JSON `build-finished` 必须 success，且只出现一个 `target.kind=["lib"]`、`name=hepta_runtime`、`profile.test=true` 的 executable。将该实际 ELF 原字复制到 `build_v1/qualified-lib-tests`，最大 512 MiB；完整 SHA 读回后保存所选 compiler-artifact 元数据。本请求从不加载或运行该二进制。旧安装的 MCP 和其来源核心文件仅作前后 pin，不替换。

## 后续功能验收是另一个请求

构建成功才可用实际 test binary SHA 冻结后继唯一请求。已经审过的 ignored 测试名为 `mcp::weight_artifact::f64_gzip::tests::real24_value_owner_native_functional_gate_once`。计划只运行这个测试，最多 5 次真实 native patch：已知价值负结果 forward/inverse 两次、缺值证据 UNKNOWN forward/inverse 两次、第三个真实 forward 一次，然后插入明确标记的合成 inverse intent，检查拒绝重放。

后继验收需独立数全部真实 native journal：应有 5 个 returned、6 个 intent，唯一未返回 intent 是事先明确的合成前缀；还要核四次正常函数返回的实际 calls 2+0+2+1、每份原字 output_hex、两次完整 R3 gzip 与 196 头恢复。不能仅相信测试内 `calls += 常量`。重复完成 key、改变合同、owner/代际错配、UNKNOWN inverse 重入和 caller bool 伪造均应保留各自结果。

这里复用已经完成且全字绑定的 Real24 保存价值证据，不重做 24 图、模型或价值 DP。原 fcfc 在旧 46,686 门的 27 个失败仍记录；value 分支必须实际消费同 subject 的六个严格负根界，并把拒绝来源与其他结构门分开。此功能测试是研究进程里的 typed owner，本轮 MCP transport=false、真实 crash recovery=false、生产资格=false；inverse 生成恢复原字的 immutable artifact，不切换运行中的策略指针。

当前 live HIA discovery 在断线后不能独立验证。先前整数/布尔 scalar catalog 的摘要、当前研究 F64 ELF 与本地 typed owner 测试是三种不同范围；均不能合并成“现有 live MCP 已向 Agent 提供 F64 端到端入口”。历史 discovery job 缺解释器的 exit 127 只说明该持久请求，不推断当前整体部署失败。
