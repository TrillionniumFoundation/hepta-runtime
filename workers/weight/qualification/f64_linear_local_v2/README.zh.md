# 本地 F64 算术资格 v2：精确系统二进制身份修复

状态：**尚未执行 Core/native 数值资格**。本阶段必须在父节点审阅、Git 发布和内容回读之后，按 `ACTUAL_REQUEST.json` 唯一请求执行一次。未派发的 ROG q2 永久保持未执行；原 local-v1 不重放。

## 保留的原失败

local-v1 原 supervisor 已等待原子进程结束，exit 1、无超时、stdout 为空、stderr 809 字节且完整。它因未取得数值 `RESULT.json` 保守写下 `UNKNOWN`，该原件保持不变。独立 `LOCAL_V1_AUDIT_ZERO_EFFECT.json` 将完整日志、原进程退出、已发布源码和空输出位置交叉核对，证明失败发生在 `L.configure` 读取系统 Python 时，位于输出 mkdir、HIA 导入、服务构造和实际调用之前。独立观察为 **0 Core、0 native、0 service、0 Actor**，不是通过新 key 重放未知效应。

失败原因是任务源码读取门只接受 root 或当前用户 UID，而本地固定 Python 二进制由环境 UID 65534 拥有。原 supervisor wall 为 0.17520981899724575 秒；原子进程 CPU 未记录，不能把 0 native 调用写成 0 CPU。原控制文件、协议和源码全部保留。

## 最小源码变化

`COMMON.py`、官方 Hepta 包全部 310 文件、203 支持文件、131 本地依赖、数学实现、Fraction oracle、95 项输入、原 driver、launcher 和所有计数均不变。

新增 `system_binary.py`，仅登记两个固定绝对规范路径：Python 和 GNU ld。每个目标都要求完整内容哈希与长度，以及精确 `uid=65534`、`gid=65534`、`mode=0755`、`nlink=1`。使用 regular-file 检查、`O_NOFOLLOW|O_NONBLOCK`，比较读取前、打开后、读后及最终路径的九项 stat 身份。`local_environment.py` 的 Python 读取和 `native_environment.py` 的 linker 读取各替换一行，并加入相应导入。普通包和依赖文件继续走原 owner 门。

这里的权限约束是禁止 group/other 写入；不是禁止 owner 写入。完整 pin 验证读取时的字节身份，不单独证明稍后按路径 exec 的原子防替换，也不覆盖所有动态库、内核或工具链信任。

同时只读核对两个目标的真实元数据、完整 SHA，以及实际 tmpfs/执行目录的 `ST_NOEXEC=false`。官方 `hia_program_native.compile_program_machine` 使用 `native_tool_identity.digest_executable`，该原函数进行稳定 regular-file 全内容摘要，不施加本次失败的任务源 UID 门；未修改官方实现，未执行链接器。

## 已完成的非原生验证

`IDENTITY_QUALIFICATION_PROTOCOL.json` 封存的 21 项全部通过：两个真实系统文件的完整读取、原 source 门仍拒绝它们、UID/GID/mode/nlink/hash/长度/路径/角色/额外字段等拒绝、group-writable/nonregular/hardlink/nonexecutable 元数据反例、读取期身份变化检查。该资格不导入 HIA，不执行链接器，也不进行 Core/native/Actor 调用。独立静审见 `SYSTEM_BINARY_INDEPENDENT_REVIEW.json`。

## 下一次唯一原生资格

协议 `NATIVE_PROTOCOL.json` SHA256 为 `daeb9e5bbcebf6008c83a05ec6fd55e3bf2a5406ca7e9ee652847c190ceb63ff`。请求 key 为 `wsp-20261226-e044-f64-linear-native-local-v2`。

`PREPARE_PAYLOAD.py` 只在新 tmpfs 目录创建 49 个小 payload 文件，并再次逐字节核原 local-v1 控制记录；复用已有 33 MB 源和依赖，不复制大源码或 Rust 二进制。实际 launcher 保留先持久化意图、原进程身份、双输出流限额、单次控制目录及不重放规则。

实际上限仍是累计 **190 Core + 190 native**，95 个固定 case 在 API 两个同 image 角色执行。四组观察均须独立匹配 Fraction 预期状态和完整 buffer 摘要；同 image 双角色本身不是独立 oracle。六个 extent case 必须实际到达内核返回 status 3，宿主 ABI 拒绝不算通过。0 warmup、0 owned、0 Actor、0 fit。

资源仍为单 CPU affinity、nice 19、每进程 CPU 60/65 秒、AS 1 GiB、主 alarm 270 秒、supervisor 300 秒加有界回收、原生 worker 20 秒；不宣称 aggregate cgroup 内存上限或与 ROG 的速度可比。完整原始结果先保留 `/tmp` 并存 Library，workspace 仅保留至多 4 MiB 小控制镜像。任何新的 UNKNOWN 仅跟踪原 control/PID/request，不能更换执行 key、host 或 owner。

本阶段仅资格整数指令实现的有限 binary64 add/mul RNE 与 compare；不包含 tanh、sigmoid、BLAS 结合顺序、完整 Actor、任意 checkpoint 支持或模型质量提升。
