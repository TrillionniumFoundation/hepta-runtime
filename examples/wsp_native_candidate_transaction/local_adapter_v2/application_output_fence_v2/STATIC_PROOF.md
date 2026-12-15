# 原 metadata OUT 应用门禁：冻结证明与执行范围

状态：v2 修订仅准备，0 新 dispatch。v1 gateway 已在 SSH 启动之前因 bytes/str 参数错误退出；其失败源和唯一回执完整保留。原 operator 1a276d4f0d9-10ced-1b637 及两次未知 retirement 的历史不改写。

## 绑定对象

原 durable request digest：
c39198c4ca0c6a14752dd3609db093340fd95b37ac3cc9413fd187b44266a4a6。

原 RESTORE_PROPOSE.py：20415 B，SHA-256
5d3bb46e806634fbe6a76322c5c74691782094f2f955312b610624df5bdd67d1。

原 source packet：338324 B，SHA-256
84b10f1633150e40b5ed0c8ccae16387381225eb17dcef37329626accc14d6fd。

原 OUT 固定为：
/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/txn_local_adapter_20261214_5177_v2/profile_context_v1。

本门禁应用源 SHA-256：e81a6947a8ff64ae4c331653163470131830ea1e75f2a0f70ca7c6971e0e4e8f。
本 Mac gateway 源 SHA-256：14750c2ea59630407a8336cbf29e6f8904f4003f63dc0c411474f84bc20f1a63。

## 原源中的效果顺序

原 main 在固定源的第 151 行调用 OUT.mkdir(mode=0o700,exist_ok=False)。
第 152 至 155 行才写入源码、packet、请求和 TRANSPORT_STARTED。
后续 source/artifact 写入、公开归档下载落盘、private prepared 还原和 journal 建立均位于该成功 mkdir 之后。
原 prepare_profile.py propose 的 os.execve 位于第 229 行。异常路径的 TRANSPORT_FAILURE 写入也在 mkdir 之后开始的 try 内。
newfile 的定义位于 mkdir 之前，但该函数在成功 mkdir 之前未调用。
冻结源码没有删除或重命名 OUT 的路径。

该证明只约束原任务的业务文件写入和后续 propose exec。此前的输入读取、解释器启动、资源设置、系统审计及管理 launcher staging 不在该效果集合内。

## 原子门证明

令 G 为固定原 OUT。原程序 O 的任何受约束效果都必须先成功执行独占 mkdir(G)。
门禁 F 只认证固定原元数据，然后也执行一次独占 mkdir(G)。

假设冻结原源不变、G 的 parent/path 身份持续稳定、没有外部删除/替换 G。
若 O 在 F 之前已成功建立 G，F 只能得到 EEXIST，不能宣布封住了已执行效果。
若 F 成功建立 G，则在这些不变式下 O 在此前没有成功越过该门，之后也会 EEXIST。
并发操作由原子 mkdir 排序，因此二者不能都成功。

成功证据是 application-only fence，不是 operator retirement，不是历史全部活动为零，也不是全主机 quiescence。
新的 gateway 不调用原 process_start，不执行原 runner，也不运行 RESTORE_PROPOSE 或 prepare_profile。

## 实现约束

ROG 源逐组件用 O_DIRECTORY/O_NOFOLLOW 打开原 parent，保留目录 fd，记录 dev/inode/uid/mode，并在 mkdir 前、证据写入间和最终读回时重新打开原路径核对。
parent inode 没有被假称为事前取得的固定数值；实际绑定在执行时首先采集，并通过完整结果交给 root 独立审阅。持续路径稳定仍是明确假设，有限读回不能证明没有瞬时外部改名。

固定原管理 request、runner、stdin 三个文件只读 SHA/extent 检查；原 request 的完整 args 和源码也与原 packet 对照。
原管理目录不写入、不创建 owner/started、不删除锁、不发信号。

仅 mkdir(G) 成功后，创建 APPLICATION_OUTPUT_FENCE.json 与 FENCE_COMMIT.json，均为 O_EXCL /0600；目录为0700。
先同步 parent，文件分别 fsync，gate 目录 fsync，文件完整读回，最后再同步 parent 和核对目录身份。
两份证据逻辑数据总上限32768 B；这不是对文件系统日志或物理块开销的承诺。

EEXIST 时原 OUT 不写、不删、不覆盖，返回 EXISTING_OUTPUT_UNRESOLVED。
mkdir 已尝试却未取得成功返回、任何持久化/路径/读回问题或缺少返回，都保留为未决状态。
不追加修复文件、不擦除部分结果、不改变 key 自动重试。
SIGALRM 使用内核默认终止行为；超时时可能没有程序级失败回执，原 H 日志和任何部分文件须保留。

## 最小运输与资源

仅两份 Python：Mac gateway 与 ROG application_fence。
Mac 固定 /usr/bin/python3，经一次 /usr/bin/ssh 调用既有 rog-ts alias，BatchMode=yes、ConnectTimeout=10、ConnectionAttempts=1、LogLevel=ERROR。
remote argv 由 shlex.join 组合为 SSH 单一命令参数，无用户提供的任意目标。没有新 ROG runtime job/owner 层。

ROG 固定原 Python3.12 ELF SHA869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff；
CPU0，RLIMIT_CPU10秒，RLIMIT_AS128MiB，独立内核墙钟计时器30秒。
ROG 仅一个进程，没有 child/model/native/solver。
Mac SSH 等待50秒；超时仅杀并回收本 gateway 自己的未回收 SSH 进程组，不信号原作业或其他进程。H 外层75秒。
Mac 系统 Python/SSH 沿用既有受信路由，没有假称做过新的二进制 SHA 资格；ROG ELF 在效果前实际核验。
若 Mac Python 提供 sys.orig_argv，核对实际 gateway body；较旧版本明确报告由冻结 H request 绑定，不能冒称内部体哈希检查。

没有新 toy、AST、compile、模型、DP 或 native 资格。本请求就是一次有界 metadata 门禁操作，root 审核发布后才可执行。
