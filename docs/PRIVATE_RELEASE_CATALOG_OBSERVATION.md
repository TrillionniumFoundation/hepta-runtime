# 发行二进制的独立 catalog 观察

`deploy/observe_private_release_catalog.py` 是显式 CI 观察器。它解决的是：
保存**刚由本次完整 Git 源正常构建的 Runtime** 真正返回的完整工具目录，
使后续版本化合同准入有原始输入。它不生成服务、配置用户主机、调用工具，
也不把一份静态 Rust 工具列表当成已经运行的 catalog。

## 准入与调用

只支持 Linux。调用方必须提供实际完整源码、原 build 输出和全长 commit/tree。
输出必须是尚不存在的任务私有目录；拒绝复用旧输出、符号链接和组/他人可写父目录。

```bash
python3 -I -B deploy/observe_private_release_catalog.py \
  --source "$GITHUB_WORKSPACE" \
  --expected-source "$RUNTIME_SOURCE_SHA" \
  --expected-tree "$(git --no-replace-objects rev-parse "$RUNTIME_SOURCE_SHA^{tree}")" \
  --build-output "$RUNNER_TEMP/hepta-runtime-build" \
  --output "$RUNNER_TEMP/runtime-catalog-observation"
```

原 `package_private_release.admit_build` 的完整源码、Git blob/mode、前后快照、
`cargo +1.95.0 build --locked --release` 回执和两二进制集合检查全部保留。
观察器在导入支持代码前，先从实际选定 Git tree 核对自身、三个支持模块和三个
旧合同的原 blob。支持模块只从已读回的 `.py` 原字节 `compile/exec`；不增加全局
`sys.path`、不使用相邻 `.pyc`，临时 `mcp_tool_contract` 模块绑定在导入后恢复。

唯一允许启动的产品命令是源码目录下原 `target/release/hepta-runtime` 的
`mcp --path <新work> --runtime-config <新config>`。二进制按原回执核 SHA、
size、mode，保留同一个只读 FD 并通过 `/proc/self/fd` 执行；在子进程尚存活时
从其 `/proc/<pid>/exe` 核对实际 device/inode/全字节和 start ticks。
该观察不证明编译器正确或整个运行时内存安全。

## 新私有配置与协议范围

Runtime 的原配置校验拒绝空 hosts，因此观察器创建唯一
`catalog-loopback-only`、固定 `127.0.0.1`、`isolated` 主机。
execute、PTY、write、job network、detached fallback 全为 `false`；
本地可读根、远端可读写根及 privileged actions 为空。
HIA、weight、static profile 均未选择。state/work/home/temp 全为新建 0700 目录。

子进程环境是显式小白名单，不继承 SSH agent、GitHub token、HIA selector、
Runtime host 选择或 `LD_*`。这里的配置和固定消息序列不等于操作系统级的网络
隔离证明，也未采样内核网络行为；报告对此保持 `false`。

消息只有以下三条，按原字节留存：

1. `initialize`，固定 `2025-03-26` 协议与空客户端 capabilities。
2. `notifications/initialized`。
3. 一次 `tools/list`，空 params。

没有 `tools/call`、重试、自动翻页、补发、shell 或 SSH 请求。
错误响应、错 id、重复 JSON key、非有限 JSON 数字、分页、重复工具、缺少严格
annotations、截断行、额外 stdout 消息、超界、非零退出或 UNKNOWN 清理全部拒绝。
初始化/目录响应保存的是实际收到的完整原始行，不能由解析后的工具数组重编码替代。
stdout 上限 4 MiB，stderr 1 MiB，单行 2 MiB；超界保留有限原前缀并明确标记截断，
不授予完整观察结果。

## 原件与合同边界

输出保留原 source-before/source-after/build receipt、调用 argv 与显式 env、
实际 stdin/stdout/stderr、三条请求、初始化/目录原响应、完整 upstream contract、
三份未改的旧合同、观察后完整 source snapshot，以及终态/清理和各原件 SHA/size。
二进制、配置、原 build 输入和完整源码在观察后再次核对。原二进制本体仍由既有
发行包保留，此观察器不另造一个包格式。

完整 catalog 不截成旧 view，不硬编码本轮 Runtime 工具总数。
原 v11 legacy view 与独立 observation singleton 必须逐定义成为实际完整 catalog
的精确子集；原 v12 原件与 cloud allowlist 均不改。
实际发现漂移时，报告保持 `HOLD`，保留原响应，不替换旧合同或减少工具。
HIA compact catalog 的独立数量和 Runtime 完整目录不混计。

成功状态 `OBSERVED` 只表示本次受限目录观察与严格旧 view 准入完成。
`operator_pair_prepared`、`live_legacy_owner_selected`、`installed_service_qualified`
和 `production_activated` 都仍为 `false`。观察器没有 HTTP endpoint/token 输入，
所以不会虚构一个已存在的 legacy owner。真正 Full Operator pair 仍须由既有
`process_request_observation_pair.py` 对实际服务自身的 endpoint/state/config
另行显式准入；CI 临时状态不被当成用户部署身份。

## CI 接线与预算

本候选已把观察入口接入 release workflow，放在原正常 build、package 和
发行二进制 artifact 上传之后，same-binary qualification 之前。该接线尚待本候选
自己的原 CI 实际执行，不改变已发布来源的资格。这个位置让目录
观察失败时，原 build/binary 本体仍已保留；不改变原包装格式或让错误观察转成通过。
新增源码控制追加在已有 source-controls 步骤内，原命令与顺序不删。
新增原件上传使用 `if: always()` 和明确文件白名单，不上传私有 state/home/temp。

观察器使用新增固定 **60 秒**观察上限与 **3 秒**清理余量；整个新增成本计入原
verify-release **90 分钟**。原 5/90/45 分钟 job、prepare 120 秒、cold 180+3、
原 installed/MCP 门限和全部原控制不变。不因新观察失败增大任何旧门限。
清理仅管理本次启动的进程组，记录原 returncode、信号、是否回收与残余组；
未经确认的终态始终 `HOLD`。

当前源码控制使用 inert Python JSON-lines 子进程和小型真实 Git fixture。
其中 synthetic build receipt/工具目录只服务负控制，不是实际发行或 catalog 资格。
实际发行二进制、真实完整工具目录及本观察器自己的 CI 终态仍须新来源执行。
