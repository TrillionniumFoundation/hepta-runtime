# AI395 实际 Runtime 配置的源定义只读观察

固定研究 Runtime 没有自动配置定位逻辑。RuntimeConfig::load(path) 需要显式路径；default_state_dir 只决定状态目录。HostConfig 必须给 ssh_target，原 native→jobs 统一走 ssh_base，没有可将 ROG 请求变成本地执行的后端。

本请求只检查两个正式源码给出的部署位置，未声称它们现在存在：当前用户安装器的 /home/qq/.config/hepta-runtime-operator/runtime.json，以及系统部署文档的 /etc/hepta-runtime/runtime.json。最多读取每份1 MiB；返回完整SHA、UID/mode/link/版本和 rog 的布尔/枚举投影。SSH目的与远端state仅输出摘要，不输出原文，不打开token/privatekey，不保留原配置。另仅读取当前PATH实际解析到的ssh可执行文件SHA，不运行它。

如果有候选，root可按实际字节明确选择并审阅后续独立state_dir绑定；该文件存在不证明它已加载或SSH认证有效。若两处均无，不宣称其他地方不存在，下一步应从正式实际启动/部署事实继续定位，不能凭空造配置或挪用Mac认证。此请求不改配置、服务、路由、源或任何旧证据。

所有H由root唯一执行；本包只经过本地AST/精确request核对。编译/27测试/四调用均为0。
