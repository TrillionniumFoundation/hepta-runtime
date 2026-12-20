# 原 gzip/F64 owner 的 MCP 接入：保证与证据边界

本文描述新增适配层的合同。编译及实际 stdio 终态应以同目录最终 aggregate 为准；源码静态结构不替代实际资格。

## 请求到原 owner 的映射

四个工具分别对应原 `patch_hia_research`、`evaluation_subject`、`validate_hia_research` 与 `restore_hia_research`。适配层只定义 JsonSchema/Serde 请求类型、逐字段转换、operator 安装和响应包装，不重新实现 gzip 解码、参数算术、文件发布或逆操作。

请求对象与嵌套 gate 都拒绝未知字段。请求不能选择 ELF、编译器、profile、后端或 state root。输入文件与保存的证据路径仍受原 owner 的授权根及完整文件 SHA 门限制。`HeadIdentity` 只表达参数身份；`SavedPolicyIdentity` 绑定已经完成的 worker、owner/supervisor 和外层终态，不把头字节正确说成行为资格。

适配层只在 operator 安装了固定配置时启用。缺省配置隐藏四条工具，直接调用也会被服务器拒绝。固定 profile/ELF 经原 loader 读取和校验，immutable OnceCell 缓存固定安装，后续请求不能更换它。

## 原 profile 与新路由记录

原 primitive 资格生成的 `owner_MCP_route_installed=false` 保留原字节。原生成器、冻结协议与方法均记载当时实际 owner/MCP 调用为零，且明确真实 Rust/MCP 接入仍待实现/资格。因此新适配层另写一份研究路由记录，并同时保留原快照 false。

响应中的 `research_MCP_route_installed=true` 仅指提供该响应的这一隔离研究 server 进程已注册该路由，不代表线上服务配置改变或生产安装。`production_eligible=false` 始终保留。旧 profile 不是新路由的通过证明；新路由仍需实际编译和 stdio 资格。

## 旧 primitive、实际发布与此次 MCP 资格

原 owner 摘要的八个输入文件逐字保持；新 adapter 自己的四文件摘要单独记录。这证明所保留源码及 profile 的身份，不单独推出所有编译 feature 下任意行为完全相同。构建与实际调用证据仍分别保存。

先前已经完成的真实 R3→576 owner 事件通过 example CLI 调用原 Rust owner，产生两次 HIA patch，完成完整目标 gzip 发布、保存策略证据接受、预声明绑定错误拒绝及原 gzip 字节恢复。该事件独立保留，不在本次重复。

本次固定 stdio 方案使用实际 `hepta-runtime mcp` 主程序，验证禁用 dispatch、工具 schema、四种路由及既有事务对账。enabled 六次调用使用原完成请求 key，要求 mutating 调用全部 `reused=true`、本次 native patch 为零。原 owner 的全部 artifact/journal 文件、source/target gzip 及既有 native intent/return 必须保持原字节。该资格检验真实 MCP dispatch 和原 owner 的已完成路径；它不冒充通过新 MCP 路由进行了第二次首次发布或再次原生模型求值。

## 一次性与失败语义

每个事件有独立固定协议、输出根、key 和监督 unit。worker 与监督分别保留 attempted/started/completed、退出码、日志字节和成本。无响应、无效或截断 JSON 不等于没有启动调用。已启动进程的状态即使在解析失败时也进入终态回执。

监督要求真实拥有的 systemd cgroup，禁止仅进程组 fallback。所有子进程会话仍在该 cgroup 的 CPU、内存和墙钟限制之内，KillMode 覆盖整个控制组。第一失败停止，不自动重复 native 或换 key 重新发起未知操作。原 owner 的 journal 和未知 native 状态拒绝语义继续由原实现负责。

## 不能由本事件推出的结论

本事件没有新的 Actor、hidden/head、价值 DP、优化器或训练调用，不产生新 NDU 增量。原 native 头与 BLAS 的分数字不同但动作相同这一既有资格不被扩张为全网浮点一致。gzip/JSON 解析与文件持久化由 Rust 执行；HIA 负责固定原生参数 primitive，不能称 HIA 原生端到端完成整个文件格式事务。

真实部署、线上服务安装、首次 MCP 发布、崩溃故障注入以及新市场窗口上的效果均需各自明确的证据。本文不把已完成的不同层次资格合并成未执行的结论。
