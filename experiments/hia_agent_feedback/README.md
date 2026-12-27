# HIA 显式计划的只读反馈

本实验衔接 [db0438e 客户端](../../scripts/hia_agent_plan.py) 和
[Hepta 0785eef](https://github.com/TrillionniumFoundation/Hepta/tree/0785eef9cebb818efdf88cfb31617acaeb839466)。
Agent 选定改动，保留原计划和修改后计划各自的独立回执。反馈只重放已有调用并给出复查建议。
没有注册新 MCP 工具，没有选出赢家，没有发布、回滚、评价执行权限。

## 哪条链路实际经过 Rust

| 已取得的材料 | 能复核的范围 |
| --- | --- |
| 独立预览服务的四个工具 | 文本计划、位置、限额及本地参考发码 |
| `--local-domain` 的两份结果 | 进程内真实 Worker 的收据与对象。没有 Rust 传输观测 |
| `DiscoveryControls` | 实际 Rust stdio 默认版完整列举、未配置隐藏及配置查询。没有 Worker 作业 |
| `--runtime` 和 `--runtime-config` 保留的比较 | Rust stdio 的十二工具目录及其中八种正式工具的完整应用层调用 |
| 独立保留的有权执行的 `--plan` 评价 | 该次共享库的固定工作负载观测。不可归入文本计划调用 |

`--capacity-v97-m3` 选中开发源码与该版本普通 direct Worker。三套源码的
工具目录相同，Worker 身份不同。安装的 M3 模块生产器只发规范对象，不能代替此处的显式计划端点。
Rust 服务为 `hepta-runtime mcp`，Python 客户端复用 Hepta 的
`MCPStdio`、`ToolClient` 和 `Session`。预览的四个工具与生产工具目录分离。

## 复算两个本地对照

在 Runtime 根目录使用受保护的 Linux x86-64 开发环境、CPython 3.12 和
`jsonschema`。HEPTA 为上述准确提交的完整干净只读检出，OUT 为两仓之外
尚不存在的私有目录。清空继承的 HIA 选择变量。测试程序会创建结果，反馈程序只读。

```sh
umask 077
E=experiments/hia_agent_feedback
python3 -I -B "$E/test_feedback.py" -v
python3 -I -B "$E/test_feedback.py" --hepta-root "$HEPTA" --output "$OUT" -v
python3 -I -B "$E/feedback.py" --hepta-root "$HEPTA" \
  --before "$OUT/before" --after "$OUT/after"
```

有源码的测试用仓库中的 `branches.hepta`、原模板和显式修改过的
`branches.hiamachine`。它分别启动预览 stdio 子进程，取得两次真实
`hia_v5_check`，再让普通 Worker 在两个独立的临时状态下各生成规范、显式两件对象。
测试断言与已登记用例相同的正文差值 −8 字节，并做跨回执、缺页尾响应、
错误传输声明、错误预算字段、篡改对象长度和虚报评价等拒绝对照。
测试不装载生成对象。两个示例工作负载输入用于冻结上下文，未执行。

保留 OUT 下的 `cases.json`，两份 `*.hiamachine`、`*.preview.jsonl` 和
`*.preview.json`，两个目录内的 `calls.jsonl`、`report.json` 以及
`feedback.json`。日志含源码、对象、回执和上下文，按私有数据保管。
工具不在原日志上做改写。复查时还需可信 Runtime 检出、Hepta 的两个指定
客户端 Git blob 及固定的语言注册表。反馈不调用 Git 或 Worker，不编译用户输入，
不调用 SSH，不用模型推算耗时。启动后的 Python 审计钩子限制写入、子进程和
网络操作，不能提供操作系统级隔离。

## 独立验证 Rust 端口

BIN 指向审核过的默认工具集 Rust 二进制。先只做发现，无需运行 SSH 服务。

```sh
python3 -I -B scripts/test_hia_agent_plan.py --capacity-v97-m3 \
  --hepta-root "$HEPTA" --runtime "$BIN" -v DiscoveryControls
```

实际调用还需要管理员授权的测试 Worker。可在同一台 Linux 开发机使用
[私有回环夹具](../../tests/hia_private_local_ssh.py)，无需部署生产服务。
[原集成程序](../../tests/hia_native_helper_mcp_integration.py) 的
`private_local_workspace`、`environment_ssh` 和 `private_local_ssh_fixture`
处理显式授权、精确 Runtime 提交、原文件身份和临时认证。其完整 main 会执行
其他原生场景，本实验不调用该 main。仅在已审核的夹具生命周期内运行下方命令。

- 夹具要求非 root 用户、现有 user-systemd 总线、OpenSSH、独立私有目录及
  `private-local-ssh-v1` 明示许可。保留 `ssh.start()`、`ssh.check_selection()`
  以及 finally 中的 `ssh.close()` 和清理错误检查。
- 管理员的私有 CFG 只绑定原回环目标、原 SSH 配置、独立的 controller、
  owner 和 Worker 状态目录。按原读写前缀和资源约束配置。普通 Worker 取
  [配对文件](../../config/hia-capacity-v97-m3-source-pair.json) 的
  `default_worker_installation`、固定解释器和该检出，`artifact_roots` 可为空。
  不沿用完整集成程序的 helper 选择。发现测试中的占位主机不可用于派发。
- 记录二进制摘要、两个准确提交、私有配置身份、原 owner 终态、
  `private-local-ssh-identity.json` 和 `private-local-ssh-cleanup.json`。
  保持原请求键和原配置。未完成操作只查原 owner，不能换 campaign 重新派发。

以下 ECHO 为全新私有目录，CAMPAIGN 是本次独立比较的唯一 ID。命令仅用于新实验。

```sh
python3 -I -B scripts/hia_agent_plan.py --hepta-root "$HEPTA" --capacity-v97-m3 \
  --runtime "$BIN" --runtime-config "$CFG" --campaign-id "$CAMPAIGN" --output "$ECHO" \
  --source experiments/hia_plan_mcp/branches.hepta --workload "$OUT/cases.json" \
  --plan-text "$OUT/after.hiamachine" --plan-preview "$OUT/after.preview.json"
python3 -I -B "$E/feedback.py" --hepta-root "$HEPTA" \
  --before "$OUT/before" --after "$OUT/after" --runtime-echo "$ECHO"
```

反馈要求已记录的十二工具完整声明。两次 describe、逐页 read、五次 artifact、
context、candidate、inspect、四次 verify 和两次 emit 共覆盖八种工具。
未触发 evaluate、adopt、rollback、slot_status。显式键沿用原
`hia-qualification/<campaign>/requests` 空间。传输内部的 accepted 轮询
及独立 owner 记录不在客户端应用日志中。回执一致不能替代这些外部来源证明。

## 从结果安排下一次修改

反馈程序要求每个目录含完整终态日志和报告，分别限 32 MiB、8 MiB，
日志最多 1024 次调用。它按原客户端重新构造每一项请求和页序，检查
Worker 的两字段请求编号、输入摘要、回执、计划、ELF 对象及其实际
`.text`，将帧大小与 lowering 证据对照。它校验报告内的预览对象字段与限额，
不重新解析原始 sidecar，也不能鉴别日志来源。用户应保留独立可信的原始材料。
同一个 campaign、重复上下文、不同源码、不同负载、不同规范对象或相同计划
不能作为两组独立对照。

- 优先查看 `before_minus_canonical`、`after_minus_canonical`、
  `after_minus_before`。字节增量为正表示变大。单函数帧大小不代表调用链峰值。
- 若 `review_actions` 提示 `hia_v5_choices`，核对原 source 与 after sidecar
  摘要后，使用原文本、建议的 function 和 value 复查合法替换。由 Agent
  选择编辑，重新通过 `hia_v5_check`，再为新任务冻结独立的比较。不得覆盖旧结果。
- 若已有另行获准的普通 JSON v5 评价回执，可加
  `--existing-evaluation "$MEASURED"`。该目录必须使用 after 的原 JSON 计划、
  同源、同负载及相同两件对象。工具只读取既有证据，保留此次规范共享库到
  after 共享库的单次对照值、指标及计时范围。文本计划通道仍拒绝执行。
  该次评价不能给出 before 与 after 的直接延迟对比。没有评价时保持 null。
  对象大小、指令字节数、工具调用耗时均不能替代性能测量，也没有全局最优、
  独立机器语义证明或端到端净收益结论。
