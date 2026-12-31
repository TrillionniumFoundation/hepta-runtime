# 从两份源码构建离线 HIA Agent

[构建器](build.mjs) 从两个固定输入集合复制运行所需文本，增加本地启动入口。
输出是可整体移动的目录。无需 npm、网络、系统安装、预先生成的 HIA 可执行文件或长期运行的服务。
这个包使用 Node 中的受限解释器运行 HIA 发码程序，仍依赖 Node.js 22 或更新版本。

## 构建与验收

在包含 [hia_flag_agent](../hia_flag_agent/) 和 [hia_x64_flags](../hia_x64_flags/)
的本版 hepta-runtime 中操作。Hepta 使用
[bd83e57e522d5717e22e8b2bd2aded9208f0caaa](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa)。
两份检出都保留 LF。H 是 Hepta 的绝对路径，D 是本实验目录。

```sh
set -eu
D="$PWD/experiments/hia_flag_package"
W=$(mktemp -d)
node "$D/build.mjs" "$H" "$W/first" > "$W/made.json"
cmp "$W/made.json" "$D/receipt.json"
node "$D/build.mjs" "$H" "$W/second" > "$W/again.json"
cmp "$W/again.json" "$D/receipt.json"
diff -qr "$W/first" "$W/second"
mv "$W/first" "$W/HIA offline"
cp "$D/accept.mjs" "$W/"
cd "$W"
node accept.mjs "HIA offline" > observed.json
cmp observed.json "$D/accepted.json"
node "HIA offline/agent.mjs" stdio
```

构建器要求目标目录不存在，父目录存在。它先核对启动入口与清单的摘要，读完并验证每个输入的类型、
长度和 SHA-256，再创建私有目录，逐一核对落盘内容，最后写入启动入口。测试输出放在包外。
构建器不会替换已有目录。若操作系统写入失败，用新目录重新构建。

[清单](index.json) 中每项依次给出长度和 SHA-256。hepta/ 与 runtime/ 分别从相应仓库的相对路径原样复制。
根目录的 LICENSE 取自 Runtime，NOTICE.md 和 README.md 分别取自本目录的
[来源说明](NOTICE.md) 和 [包内用法](USAGE.md)。另有启动器 agent.mjs 和清单自身。
完整结果是 89 个文本文件，共 2,560,985 字节。

[构建收据](receipt.json) 的 sha256 是对两个小写十六进制串与各自末尾的 LF 再做 SHA-256，
顺序为 index.json 摘要和 agent.mjs 摘要。固定值为
`ed2770cc54ce101ea6e3e7187b630a5f17c1fb6ba3aa6610a045ac80619bf5bb`。
逐项校验范围是清单中的固定文件，不包含权限、绝对路径、时间戳或未列出的文件。
包摘要用于与可信发布记录比对，不替代代码签名。

## 独立性和范围

[accept.mjs](accept.mjs) 自身只用 Node 标准库，可单独复制到包外运行。
它通过包入口运行 verify、test、replay 和 stdio。最后一次从真实管道完成初始化、发现、建议、
选择及导出，逐项核对饱和加法的七个对象，再确认更换门槛时旧上下文被拒绝。
标准输入以 LF 分帧，验收只读对象数据，不调用生成的机器码。

[冻结结果](accepted.json) 在 Linux x86-64 的 Node 22.23.3 上复验。
两次生成的包逐件相同。移除临时 Hepta、Runtime 和第二份包后，从包外路径运行验收脚本，
获得 80 条编号回复、182 次对象核对，另由启动入口核对 7 份导出。还检查了原始输入变更、
已有输出目录、目录内文件变更和额外主机路径参数均会失败。

条件计划仅覆盖五个绑定的纯 u32 Core、各自的 v1 和 v2 原文及已验证的候选。
其他九个旧工具仍按各自既有范围工作。该包不含通用在线证明器、远端连接、
系统链接工具或手机运行时。详情及本地 MCP 配置见 [包内用法](USAGE.md)。

保留所有入选文件的原有声明和 Runtime 的 Apache-2.0 许可证。固定 Hepta 版本未找到顶层授权声明，
由使用方提供可依法使用的本地源码。向其他人提供含 Hepta 的包前需要确认相应权限。
