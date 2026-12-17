# 711 完整源码与原 19 门 CI 续接

本目录记录三个不同事实：完整 Git 源码准备、原 CI 控制文件封存、原 19 门的唯一实际执行。它不替代先前 target23 的结果，也不把 23 项局部资格称为完整 CI。

## 固定源码与原失败

实现提交为 `711deab7dcbec77a1a750d7b28c5b074aad649e0`，Git tree 为 `f7d2998344340c596d44c984496e4340ee52ac50`，位于 Runtime 的 `research/wsp-hia-dual-solve-20261213-5177` 分支。根代理已独立发布并核对三个 SSH 源文件。与 c6 完整树相比恰有四个路径变化：三个 SSH 实现/测试文件以及 c6→9a41 原有的 cloud router 诊断变化。

原 c6 全 CI 的结果仍为：前六门完成；第七门运行 2,881 项，2,880 通过、1 失败、46 跳过；第八至第十九门未执行。旧 RESULT SHA256 为 `f6ae56785316dc64f847f478c5f697ea452fe215cc19cb17dfd1ffd5d9cf34d6`。更早 20f 失败也保留，不重写历史。此前新 SSH 修复的 target23 为单独的 23/23 局部资格，已另目录发表，不在这里重跑。

## 完整源码准备

准备 v1 在执行任何 clone/build/gate 之前遇到磁盘准入拒绝，保留 exit 2 原件。v2 明确区分轻量源码准备与实际完整 CI：准备只用 1 GiB 上限、6 GiB 磁盘和 2 GiB 可用内存门；实际 CI 仍维持原门，未降低其资源要求。v2 以独立对象存储复制已有 c6 Git 对象，随后固定 HTTPS fetch 已发布 711，detach checkout。禁止 alternates 与硬链接，不复制 target。

v2 权威 succeeded/exit 0，61.516 秒，四条受控 Git 命令均成功，全部后代已回收。完整源码为 12,087 个文件、268,483,837 字节，逐行 manifest SHA256 为 `abf596281237ca78fdd5e9a8194ef28d8a3d06e830a2d2150f08f83e5a06637a`。完整 JSON manifest 为 3,142,252 字节，SHA256 `1592e863727e5d945d176d1ba7b522da78c551d7f696bc2cff7ba8168e029e4d`。本地 `PUBLIC_SOURCE_MANIFEST.reconstructed.json` 是由已保存完整 c6 manifest 加四个实际固定差异按原 canonical 编码重建，整文件 SHA 精确等于远端原件；其来源不伪称整份 3 MB 文件已通过二进制传输。

原 c6 源码在准备前、后和 finally 均按所有文件核验未变。新短 TMPDIR 做过真实 16 MiB 写入、64 GiB+1 稀疏逻辑长度及 90/107 字节 UNIX socket bind/listen；探针均移除。准备成功不代表 CI 成功，也不预留后续资源。

## 原控制与资源门

`ci_controls` 包含 24 个封存控制文件；原 19 份 shell 步骤逐字保持，Cargo profiles、单构建任务、零增量编译、两个独立 nextest 进程模式、零自动重试均保持。已审 owner SHA256 为 `6ba22c80afa757784e966df179dc9ea28b6d6b42108551a18239785c18fc09c1`；SEAL SHA256 为 `f1d3063483cbe417df202dce0d3cf4e71309744b768af3e8bf0ad75e4c2bf490`。

初始磁盘门的原代码数值是 30,064,771,072 字节，即 **28 GiB**。此前摘要“30 GiB”是单位错误，现纠正为原字节值；没有修改门槛。初始 MemAvailable 仍为 12 GiB；逐门要求 4 GiB 磁盘、8 GiB 内存；运行中磁盘下限 2 GiB。外层 H 请求仍是 AI395、`/usr/bin/python3.14`、CPU 100%、MemoryMax 14 GiB、9,180 秒。owner 9,000 秒、runner 8,700 秒、65 GiB RLIMIT_FSIZE 保持原合同。

编译输入与原产品快照的联合路径集合为 534 项：529 项字节相同，5 个明确变化由原有两项 cfg(test) 变化和本次三项 SSH 文件组成。完整 711 Git 树在每门之前及之后重核；原产品源码和原 MCP 二进制在开始与退出核验；旧 c6 失败原件也在退出重核。

## 资源调查与唯一执行

AI395 先前可用磁盘不足。只读检查的已知旧 WSP build 缓存已不存在，没有删除文件；同一探针后来观察到实际可用磁盘 39,124,934,656 字节。ROG 的六个 Rust1.95工具字节与原件一致，但当时内存不足；desktop 的资源和 Rust 工具通过，但已知路径没有 Python3.14，未迁移 CI。desktop 一次只读 Python 路径探针 launch_unknown 被正式 fence；历史执行仍未知，后继只读探针独立记录，不能算科学任务重试。pocket4 的只读资源探针已权威 exit 0，但日志读取遇 SSH 连接故障，未虚构未取得的资源数值。

原 AI395 create-only staging job `1a28346254c-774e-13a0` 已 succeeded/exit 0，25 个文件（24 控制加 SEAL）精确回执。它只向已准备的隔离根新增 controls，不写源码、产品或 checkpoint。

唯一完整 CI job 为 `1a283468aad-774e-13aa`，请求 digest `e8ab09f105a7226a081e84c8f2378d56960ea21907e1036b369a2a9da5b5a945`，稳定身份 `wsp22-p1-original19-ci-711-ai395-ef7f2d66edc9-v1`。实时初始准入记录为磁盘 39,117,090,816 字节、MemAvailable 17,632,026,624 字节。这里的进度快照只记录已经取得的回执；完整结论必须等原作业终态、最终 RESULT/COMPLETE 及全部日志校验。期间不因工作区或观察通道离线另起完整 CI。

这是一项源码与运行时回归资格，不是 GitHub workflow 运行、prospective merge、六主机 release、生产部署或模型质量实验。没有训练、没有质量数据选择、没有修改 live checkpoint。
