# 本地 HIA 函数选择与设备能力边界

这是 hepta-runtime 侧的独立实验，复用 [hia_local_bridge](../hia_local_bridge) 的 MCP stdio 会话和 Hepta 移动演示中的 `mix_bytes`。单一服务实例只认识安装时绑定的一份程序，客户端只能提交数据。五个目标有对象，当前只开放原生 Linux x86-64 或原生 macOS arm64 主机上的实际调用。默认全部禁止。

本实验没有连接手机、枚举设备、探测局域网、建立配对、安装证书或运行网络服务。Android 与 iOS 的对象仅供核对包内目标。无法仅凭机器码认定执行设备，例如本包的 Linux ARM64 与 Android 可重定位 ELF 完全相同。旧回执、模拟器和主机代算均不构成手机调用证据。

## 复建受控程序包

在可信 Linux x86-64 私有目录使用 Hepta 的 `experiments/hia_mobile_app`、`experiments/hia_portable_sdk_corpus` 及 `experiments/hia_portable_kit` 准备的归档。KIT 的 SHA-256 为 `5097662b793ccc8d4b56ade8a129d837e04fff9d71db7444f329f3bde1738bba`。HEPTA 指向 Hepta 源码根，RUNTIME 指向含本实验和 hia_local_bridge 的 hepta-runtime 源码根。

~~~sh
set -eu
umask 077
APP="$HEPTA/experiments/hia_mobile_app"
python3.12 -IBS "$APP/prepare.py" --kit "$KIT" --source "$APP/mix.hepta" --packet "$PWD/program.json"
~~~

固定 program.json 为 14,854 字节，SHA-256 为 `35665aedd33d4961abfcf05136bf1aca48d21693869b02f1692fba70e1c90dac`。该步骤实际用离线 HIA 工具生成五个对象和同一接口头。另一台机器只需要这份已核对的程序包、下述实验源码及依赖。这里不包括远端传输方式。

## 每台主机独立安装与操作

实测 Linux x86-64 使用 Python 3.12 和 /usr/bin/cc，Apple Silicon 上的 macOS 使用 Python 3.9.6 和 /usr/bin/clang。需要系统 C 开发工具和当前用户私有、可执行的目录。安装时核对程序包、HIA 源码、SDK 读回工具、C 调用器及 MCP 适配器固定摘要。安装器用现有 SDK 检查器核对 ARM64 ELF 和两个 Mach-O 的平台与代码，随后只将本机对象链接到固定的 C 入口。最终映像里必须有且只有一处预期函数字节。安装器会主动运行应用自检，含 7 组正常输入和 2 个 ABI 错误。此操作由本地操作者显式执行。

~~~sh
set -eu
umask 077
D="$RUNTIME/experiments/hia_local_device_contract"
B="$RUNTIME/experiments/hia_local_bridge"
W=$(mktemp -d)
python3 -IBS "$D/install.py" "$HEPTA" "$B" "$PWD/program.json" "$W/live"
python3 -IBS "$D/call.py" "$W/live" describe
~~~

先查看 current_host。以下 Linux 示例显式选择主机，macOS 上改用 arm64-apple-macos13。每次 call.py 都启动新的本地会话。

~~~sh
TARGET=x86_64-unknown-linux-gnu
python3 -IBS "$D/call.py" "$W/live" mix --allow-host-mix --target "$TARGET" \
    --input-hex 0180 --output-hex 7ffec0 --mask 0x123400ff --seed 0xffffffff
~~~

返回值为 249，写回十六进制为 7d7dc0。第三个输出字节保持原值。若首选设备不可用，默认返回 target_unavailable。只有操作者另行显式指定可用主机，才允许以下单次回退。

~~~sh
python3 -IBS "$D/call.py" "$W/live" mix --allow-host-mix --target aarch64-linux-android \
    --fallback-target "$TARGET" --input-hex 0180 --output-hex 7ffec0 --mask 0x123400ff --seed 0xffffffff
~~~

此时 fallback_from 为 aarch64-linux-android，execution_target 必须是本机目标，origin 为 local_host_native，mobile_execution 为 false。不会标记为移动端执行。

## MCP 会话

真正的服务命令为 `python3 -IBS "$W/live/server.py"`，默认只读。操作者额外加 `--allow-host-mix` 才允许在这一进程内选用已安装的函数。通过私有标准输入输出完成 initialize、notifications/initialized 和 tools/list。原桥的三个工具槽只映射为下表三个方法，原来的汇编和读取工具不会在本服务注册。

| 工具 | 行为 |
| --- | --- |
| hia_device_describe | 返回协议版本、五个目标的 profile、本机目标、当前可调用列表及限制。可调用列表最多一项。 |
| hia_device_select | action 为 select 时需完整提交 version、所选 profile 和 limits。profile 明确包含 target、package_sha256、source_sha256、object_sha256、function、function_sha256、core、abi。调用成功返回本会话内递增的 selection。另支持 cancel、revoke、disconnect。 |
| hia_device_invoke | 提交 selection、target、从 1 开始的连续 ordinal、input_hex、output_hex、mask、seed。只返回本次主机真实调用和独立对照通过的结果。 |

- 协议版本为 hia.local.mix.v1。每行最多 16,384 字节。limits 的四个字段都必须指定，input_bytes 和 output_bytes 上限各 256，calls 上限 4，ttl_seconds 上限 30，均为正整数。实际输入输出可为空。mask 和 seed 是无符号 32 位整数。
- select 使旧选择失效。选择包内的非本机目标时返回 refusal 序号且没有计算。回退需要再次选择本机完整 profile，并在有效期内提交对应 fallback_of。旧序号不可复用。选择和序号只用于关联本地会话，不是身份凭据。服务没有创建授权协议。
- 到期使用本机单调时钟，调用前与发布结果前均检查。校验通过并开始调用即消耗次数，失败后关闭本次选择。C 入口使用独立缓冲区，检查只读输入、全部可写结果和两侧保护字节。服务另行核对返回值及写回结果。请求不接受文件路径、源码、机器码或自选函数。
- cancel 清除本次选择，revoke 停止当前进程后续选择与调用，disconnect 将会话置为断开。输入 EOF 后进程退出。恢复需要本地操作者另外启动新进程。顺序会话不能中断已经开始的调用。超时后不发布结果，不能据此断言未执行。操作者对本地进程和安装目录有完全控制，不能按此设计开放给不可信的远程客户端。

## 结果复验

~~~sh
python3 -IBS "$D/verify_host.py" "$W/live" > "$W/actual.json"
# Linux x86-64
cmp "$W/actual.json" "$D/linux.json"
# macOS arm64 使用以下一行代替上面的 cmp
# cmp "$W/actual.json" "$D/macos.json"
~~~

| 主机 | 读回的函数字节 | 真实 MCP 调用 | 拒绝检查 |
| --- | ---: | ---: | ---: |
| [Linux x86-64](linux.json) | 1,090 | 52 | 42 |
| [macOS arm64](macos.json) | 728 | 52 | 42 |

两个主机各重放两次，单次原生调用中有 48 组长度交叉用例，另含 2 组显式回退与 2 组额度用例。按调用顺序汇总输入和结果字节的 SHA-256 均为 `d41fc0389f40a6d5635ec3acaf613cead3bb9612ba0298728768981b173fff1f`。验证器从新进程实际取结果，不会把磁盘历史回执作为调用输入。这些离线数据可供重放对照，无法证明远端设备身份或应用已部署。
