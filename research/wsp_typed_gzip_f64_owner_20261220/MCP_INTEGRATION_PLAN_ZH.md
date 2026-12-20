# 现有 CLI 与 MCP 接入的最小差距

状态：只读源码审查与实现草案，**0 次新增编译、native、Actor、DP 或模型修改**。本稿不是 MCP 接入成功回执。

## 已有真实能力

`examples/weight_gzip_f64_hia_owner.rs` 初始化原 RuntimeConfig，并由 operator argv 给出 profile、精确 profile SHA 和 kernel 文件。它直接调用 `weight_artifact::f64_gzip` 的四个原函数：`patch_hia_research`、`evaluation_subject`、`restore_hia_research`、`validate_hia_research`。真实 R3→576 事务已经走过此路径。

当前 `src/mcp/server.rs` 的工具目录和 handlers 有原 `weight_artifact_*` / `weight_cohort_*` 等入口，但没有本 gzip/F64 格式。`src/mcp/runtime/config.rs` 有固定 F32 cohort、reachability、saved-H、KKT 安装项，没有 F64 gzip 安装项。核心请求类型目前派生 Serde，没有 JsonSchema。`mod.rs` 的模块公开和 example CLI 不能代替 MCP 工具注册。

## 最小修改集合

| 文件 | 最小职责 | 不应复制的逻辑 |
|---|---|---|
| 新 `src/mcp/weight_gzip_tools.rs` | JsonSchema/Serde wrapper、严格字段映射、operator 安装解析、调用四个原函数 | gzip 解析、数学预算、日志、native、发布、逆操作 |
| `src/mcp/mod.rs` | 注册新工具适配模块 | 原 owner 实现 |
| `src/mcp/runtime/config.rs` | 默认关闭的固定安装配置及启动验证 | caller 选择 ELF/profile 路径 |
| `src/mcp/server.rs` | 四个 tool handlers、目录与 annotations | 将 CLI 子进程再包一层、引入另一 owner |
| 新适配层测试/隔离 MCP driver | tools/list、schema、禁用/错误配置、dispatch 和固定事务资格 | 重新运行 13,452 head/argmax 或模型 DP |

建议工具名为 `weight_gzip_f64_patch`、`weight_gzip_f64_subject`、`weight_gzip_f64_validate`、`weight_gzip_f64_restore`。subject 是只读；validate 会写 journal 并可能执行逆操作，必须标为有副作用。patch/validate/restore 继续使用核心 retained owner；HTTP/MCP 请求取消不能被错误转化为重新发送未知 native 工作。

## 服务配置边界

1. 新配置 `weight_gzip_f64_hia: Option<Installation>` 默认 None，缺失时拒绝该研究格式工具。安装只由 operator 提供 profile 绝对路径、精确 SHA、kernel 绝对路径。工具参数只可以断言身份，不能选择安装、ELF、ABI 或后端。
2. 启动时验证绝对规范路径和既有安装文件权限规则，调用原 `InstalledKernel::load` 完成 profile/kernel 精确检查，保留不可变的已核验字节。加载仅做文件与身份检查，不执行 native。不得因错误配置自动改用 F32 或 Rust patch。
3. source/target 及缓存回执继续经过核心 `rea_files::read_bounded` 与 `controller_workspace_roots`；state_dir 使用原私有 namespace、quota 与锁。MCP 参数不能增加 roots，不能指定新的 state_dir 或线上 incumbent。
4. SavedPolicyIdentity 当前是固定证据的身份消费，不是任意用户回执的质量认证。工具说明必须保留 worker/supervisor/outer 完整绑定及同 UID 信任限制。若服务需要把它提升为 operator 授予的质量准入，须另加 operator 固定的回执白名单；本次没有这种升级。
5. 路由与配置的新审计身份应另记。核心 `implementation()` 绑定的八个文件是三个 f64_gzip 核心文件、weight_artifact、cohort、hia_patch、rea_files 和 Cargo.lock。用独立 wrapper 可以不修改这八个字节，保持旧 owner 实现链；server/config/mod 的新身份仍需单独冻结与验收。

### 必须显式处理的 profile 历史字段

原资格化 profile 含 `owner_MCP_route_installed=false`、`production_eligible=false`，原 loader 明确核验它们。不能把该 profile 就地改成 true，再声称旧 profile/hash/owner 身份未变。

最小兼容方案是将这个原 profile 明确作为**既有 primitive 资格快照**保留，另建 operator 安装/工具适配层记录，说明此后新增的是隔离 research MCP route，production 仍不可用。这项语义必须在新冻结协议中明确，而不是静默把旧“未接 MCP”字段当作当前全系统状态。若项目把旧字段定义为持续禁止任何 MCP 调用的策略，则需新 profile 与重新资格化身份；不能以 wrapper 绕过该策略。当前稿没有擅自改变其定义或启动新路由。

## 最小资格次序

先在隔离源码/服务根冻结 source、Cargo.lock、配置、原 ELF/profile、wrapper schema 与预算。仅编译适配层并做必要功能测试，检查缺失配置禁用、未知字段拒绝、工具目录/schema 与原核心映射。再由一次独立有界 MCP 协议验证实际 JSON-RPC 进入四个原函数、返回完整 receipt、同 key 不增加 native，并验证原自动 inverse 路径。原 13,452 策略资格继续只读复用。

不能仅凭 tools/list 或直接调用 wrapper 的 unit test 声称实际 MCP 事务已资格化；也不能仅凭 MCP 成功声称生产部署或新质量增益。实际 MCP 调用数、native patch 数和失败记录应成为单独的新事件成本。本提交只提供此方案，未执行该新事件。
