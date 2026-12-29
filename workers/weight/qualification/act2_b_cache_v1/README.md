# 固定 ACT2 B-cache 质量角色资格

本目录保存已执行的驱动源码、严格记录桥，以及去私有路径的结果和协议投影。生产接口说明见../../NATIVE_QUALITY_B_CACHE.md。

DRIVER.py与剩余144次实际运行源码逐字一致：e40cc42ea8c99625dd9e6cd57b4f20560c4a7d1388ad229b9e9404e889b78535。reference/record_bridge.py与成功只读审计和实际144行资格共用相同字节：29c56f7499b34eb1a2694efa4e0a6e69f15acd981231142b9c368766f16b23e5。

真实协议为41772B/a12e86ea83d80f51068be037afaa2b755607110f6d5694880135dc87b6ae03ca；真实RESULT为590129B/286e29cf96af1651b71ba102acc5993b8c8558e1972d736b25152eac46fd97fa。PUBLIC_PROTOCOL.json是明确的去路径投影，不是原执行协议，不能直接用于执行。

## 完整复核所需材料

驱动需要私有冻结bundle中的worker_bundle、固定Hepta source、121文件依赖闭包、48角色输入、已核原72证据、管理员host配置和单次准确批准。它不安装环境、不搜索替代版本、不接受caller私有数据。仅复制本目录不构成完整可执行环境；缺失任何绑定输入必须失败。

实际命令形状：

```text
python3 -I -S DRIVER.py --protocol <private frozen protocol> --protocol-sha256 <exact SHA256> --approval <unique approval record>
```

该命令不是重跑已完成资格的授权。驱动保留新输出必须不存在、原72逐字保持、固定菜单、实际cgroup、原client终态、未知不重发及失败cleanup合同。

record_bridge.py只读取已保存记录。它只允许transport追加的唯一cost字段，严格核键集、类型和零模型计数；逐条核batch row→原lifecycle intent/done→official owner/runtime-hash request。未知字段不能被忽略。

## 已完成的两会话证据

原job1a2af913d0e-d253-2a5a7保留failed/exit1，但其original72已完成并经只读审计。第一次只读审计的KeyError也保留。成功审计job1a2af9cd4c7-d253-2a6f0核1062原件、72身份链、144 buffer metadata及实际Rust回传，0新科学。

新job1a2afa7f7c0-d253-2a842可信succeeded/exit0，stage72/inverse72、6个串行原client终态、controller restart同worker、同key零新增owned、冲突拒绝、预算拒绝和关闭均通过。两会话216 owned，另有4 Core+4 native准入；原单会话216没有通过。

原数值大套件、模型捕获、Torch、RN参考和v2/softmax未重跑。固定三候选之外不作质量、收益或holdout结论；该资格未再次执行patch/inverse。

PUBLIC_RESULT记录实际计数、门、scope和成本；SOURCE_IDENTITY区分生产、执行和回归字节。私有bundle保留完整protocol/approval、原始buffers、adapter/cache、SQLite/journal、controller交互及失败终态。旧结果不改标新commit，也不因只读审计通过而改写原failed状态。
