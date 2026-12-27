# Rust 端口与同机 Worker 的独立复核

这是 [两份原始对照](README.md) 之后的可选实验。默认不启动任何服务，不会选择
其他主机、工作负载、计划、执行模式或生产器。仅在获准的独立 Linux x86-64
开发机上运行。使用 Python 3.12 和已有的 jsonschema。对生成的目标只读对象字节。

## 权限和边界

仓库的 [private-local-ssh-v1](../../tests/hia_private_local_ssh.py)
夹具要求普通非 root 用户、本人控制的工作区、现有 OpenSSH 和 user-systemd 总线。
正式实验调用原 `private_local_workspace` 和 `private_local_ssh_fixture`。
由原夹具管理临时身份、回环监听、有效策略、原进程和清理。驱动不读取或复制私钥，
不使用现有 SSH 目标，不改认证、网络设置、系统服务或生产配置。

原 [Linux operator 配置](../../src/mcp/runtime/config.rs) 在允许执行作业时
要求显式 `allow_job_network=true`。与原集成夹具一致，正式运行因此需要另有
operator 作业网络权限，并显式给出 `--allow-job-network`。驱动只选夹具提供的
回环端点，不请求任何外部服务、下载或编译依赖。operator 本身不能证明外网隔离。
如要求离线，请在已具备外部隔离且允许原夹具回环的环境运行。缺少任一许可时只做预检。
没有降级到其他模式的路径。

## 预检

从本提交的干净 Runtime 检出根目录运行。R 是审核过的本提交完整 SHA，
直接父提交为 660ba3f1766a512ecd4a20c530b2efaab4912619。HEPTA 是
0785eef9cebb818efdf88cfb31617acaeb839466 完整干净检出的绝对路径。
OUT 是上一步 `test_feedback.py` 已保留的结果目录，含原始 before、after、
feedback.json、cases.json 及 after 文本计划和预览。BIN 是受保护、无组或其他人
写权限的默认版 Runtime 可执行文件，SHA 是独立审核记录中的二进制 SHA-256。
路径全部使用无软链接的绝对路径。保留编译记录，摘要一致不能证明构建来源。

请使用干净的开发环境。原源码检查拒绝未审阅的 Git、编译器、Python、动态载入和
HIA 环境选择，以及源目录里的编译缓存。无需访问远程仓库或构建 Runtime。
以下命令用 Bash 数组保留同一组选择。

```bash
E=experiments/hia_agent_feedback
python3 -I -B "$E/test_runtime_echo.py" -v
COMMON=(--hepta-root "$HEPTA" --controls "$OUT" --runtime "$BIN"
        --expected-runtime-source "$R" --expected-runtime-sha256 "$SHA")
python3 -I -B "$E/runtime_echo.py" preflight "${COMMON[@]}"
```

无子命令只显示帮助。单测检查参数隔离、显式身份、原作业键和无关作业保护。
预检调用本地 Git 和原只读源检查器，核对 Runtime 与 Hepta、二进制、原始夹具、
语言资料、两份日志、手选计划及原反馈。它不探测 Worker，不启动 Rust、SSH
或用户作业，不发射对象，不写试验输出。`PREFLIGHT_ONLY` 不能作为链路通过证据。

## 已获准的正式实验

ROOT_PRIVATE 是该开发机上已获准的私有根目录，ECHO_RUN 是它下面尚不存在的
全新目录，旁边的同名 `.private` 目录也必须不存在。两个目录均在源码和 OUT 之外。
CAMPAIGN 是此独立试验的新 ID。不得把未决试验换名重发。

```bash
umask 077
python3 -I -B "$E/runtime_echo.py" run "${COMMON[@]}" \
  --environment-profile private-local-ssh-v1 --allow-private-local-sshd \
  --allow-job-network --private-local-root "$ROOT_PRIVATE" \
  --output "$ECHO_RUN" --campaign-id "$CAMPAIGN"
```

在打开夹具前再次检查原材料，观察默认 Worker 安装身份并复算原计划和对象。
使用固定 `MCPStdio` 拉起 Rust `mcp`，验证当前 12 项 HIA 工具声明及
`effective_config`，要求专用控制器初始无作业。调用原
`ToolClient`、`Session` 和 `hia_agent_plan.run`，只允许八种对象比较操作，
四次验证、两次发射。每个应用调用前后检查源导入清单和原夹具选择。
原 transport 仍独占对 accepted/unknown 的原操作观察。地址、时限、资源及权限
不由应用请求指定。

按原 profile、工具、显式请求键或观察键及只读请求身份匹配全部原作业。
重复读取可能使用同一个作业。对两次发射单独保留原终态、完整标准输出和空标准错误，
验证 Worker 报告与工具响应逐字段相同。仅对该新控制器中能绑定到本试验的未终止
作业使用原取消和有界等待清理，出现这种情况即为 HOLD。不会重发任务。
反馈在独立子进程中只读复核，最后还须通过终态、端口退出、夹具清理和源身份复查。

## 单独重放记录

```bash
python3 -I -B "$E/feedback.py" --hepta-root "$HEPTA" \
  --before "$OUT/before" --after "$OUT/after" --runtime-echo "$ECHO_RUN/echo"
```

结果目录应按私有数据保管。启动、配置、完整协议、应用日志、作业和清理分别留存。

- `started.json` 初始为 HOLD。`report.json` 最终状态须为 PASS 且清理无错误。
- `protocol.json` 包含真实端口交换，`echo/calls.jsonl` 和
  `echo/report.json` 为原应用层比较格式。
- `owner-calls.jsonl`、`owner-canonical/`、`owner-planned/` 和
  `report.json` 中的 owners、terminal_jobs 用于核对原作业。
- `private-local-ssh-identity.json` 与 `private-local-ssh-cleanup.json` 由原夹具生成。
  保持原私有状态目录在本机，不打包或发布。
- `feedback.json` 应保留原两项对照并附加 runtime_echo。
  该文件可能早于清理写成，单独存在不能判为 PASS。

本实验不包含原生目标执行、采用或回滚，不测量目标延迟，不继承全量 CI、
冷构建、自举、部署或原生安全保证。
