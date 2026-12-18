# MCP 直接复用原 HIA cohort owner

本次修改在既有两个 cohort 工具中接入 operator-only `weight_cohort_hia` 安装配置。工具参数不能选择 kernel、profile 或 backend。配置省略时保持原 Rust 行为及配置序列化；安装加载在原 retained transaction 和四个并发许可内完成。

原 manifest ID 和 durable intent 已绑定完整 `hia_patch` execution，包括 profile、kernel、HIA source、compiler 和 word range 身份；`null` 对应原 Rust 后端。代码继续使用原 manifest、journal、effect fence、原子发布和反向编辑，不另造事务系统。旧 Rust artifact 即使后来启用 HIA 也仍以原 Rust 路径恢复。HIA artifact 必须匹配原安装身份，缺失、错误或变化的安装不能降级。

冻结清单共 660 文件，改动限于 config、现有 cohort/HIA 模块、相应 sibling tests 和工具说明，无新依赖。原 memfd seal 测试移至 sibling 文件。新测试覆盖配置路径/pin、未知字段、policy digest 及跨配置的旧 Rust 恢复。

接口资格只重复此前完整 Fit53 checkpoint 的 98 词精确编辑及完整父本恢复，另验证跨配置重放/恢复和错误安装拒绝；所有 Actor、planner、统计 gate、新质量样本与新 entropy 调用均为零。identity-conflict profile 是拒绝夹具，不是新获得资格的安装。

协议与源码先推送，实际编译/测试/stdio 结果后附。dca160a9 的主线 Rust gates 不适用于这个不同源码。该阶段不修改线上配置，不证明模型准入、全 feature 全套 release 或生产部署。
