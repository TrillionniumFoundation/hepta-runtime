# ROG 固定 66-call 输入的原字节组装

状态：源码与请求已封存，尚未写入 carrier、执行组包、创建 plan、分配运行时或调用科学子进程。

## 唯一目的

本地环境恢复后原 /dev/shm TAR 不存在。本步骤复用 ROG 上仍存在且已逐 SHA/version 读回的原件，把相同 66 个成员按原冻结 USTAR 规则重新装入运输容器。它不重新生成图、特征、标签、checkpoint、价值或任何实验结果。

目标必须逐字等于原本地已核对的 TAR：31,733,760 字节，SHA256 c1554cee83e46cd4b73ffbc2187dab641fc1b0121a68747bc96f0c09e8f1f568；66 个 regular 成员，内容共 31,679,754 字节。任何差异均失败保留，不能修改 expected hash。

## 既有字节与小载体

ROG 直接读取五个原件：26,181,794 字节 PRIVATE_ORIGINALS.zip、1,116,907 字节 PUBLIC_ORIGINALS.zip、48,544 字节原 ELF，以及原 78-call 的 RESULT/COMPLETE。绝对路径、原版本和完整 SHA 在协议中。BUILD_BINDING 原文把 ELF 名称闭合到 q32_branch_dag.so；不是主机扫描或推测路径。

私有小载体仅 332,041 字节，保存 21 个原科学源码、2 个原标签文本、1 个原绑定模板、1 个原字节 helper 和3个已冻结控制文件。私有 Git blob 2cbf25bcfe0c25185b96773f55b21292c36c4fa5 的整 SHA 为 38c841a91711ff65e49dbd036ddd711c5a713b5f8afed1bef89becc930281559。标签来自精确发布的 e0d0b762… 原 tar.xz；两个成员只恢复原始 UTF-8 字节，未解释、重算或修改标签。完整载体必须保留在私有仓库和任务目录。

只需一次官方 H binary_write，expected_version=absent，将上述载体写到协议指定新路径；不上传整个 31.7 MB TAR，不建立新的网络通道。write 接收不明时只检查该固定文件，不能重新发出写入。具体组包请求已经给出，仍等待 root GO。

## 执行边界

唯一 stage 请求使用既有 /usr/bin/python3.14（实际 ELF 7,477,160 字节、52e0a13e…），一 CPU、进程 AS 512 MiB、CPU 20 秒、25 秒 alarm、H 外层40秒。它与将来 Colab 的 Python 3.13.18 科学环境不同；组包只依赖标准库，最终整 TAR 和逐成员 SHA 才是同字节的判据。

代码先绑定 carrier 与源码，再 create-only 取得专属 stage 目录。原件完整 size/SHA/version 通过后，才写新小文件及38个选定公开成员。公开 ZIP 的完整40项集合及 regular 属性先核验；只解压38个实际输入，验证每项 SHA，不解析数据 JSON。私有大 ZIP 始终是不透明原字节。

TAR 使用已经过原12项资格且本次逐字未改的 private_bundle.py。生成后另以 tarfile 读回完整 TAR，对 66 项名称、大小、SHA、UID/GID/mtime/mode 检查。最后再次核五个原件版本，并逐字读回生产入口和私有 manifest。原科学21文件、66-call预算、原 ELF、所选标签与输入不变。

本次仅新增两个 AST 解析检查，0.006440647秒通过；没有执行待审 stage 源、重跑原12项资格、导入数值模块、启动子进程、调用 provider 或运行 native。AST 收据保留原 stdout/exit。

## 成功和失败的含义

成功仅说明输入运输字节已准备，不代表 plan、allocation、PUT、科学完成或模型能力改善。root 必须取得权威 H succeeded/exit0 和 RESULT/产品读回，核完整 TAR 与66项身份，才可另行批准正式 plan。RESULT 单文件不足以认定通过。

stage 根、目标根和所有文件均 create-only；不删除任何原件、旧 claim、失败痕迹或新 partial。首次键为 wsp-colab-fixed66-byte-stage-20261215-5177-v1。UNKNOWN 仅观察该 job/键/目录，不自动重试。父目录稳定、无外部同 UID 写者删除替换属于明确前提；空间64 MiB 检查只是观察，不是预留。25秒 alarm 是异常边界及成功验收界，失败收尾仍受 H40秒外限；不把它描述成所有持久化都在25秒内完成的独立平台保证。

原科学输出上限64 MiB、单科学文件16 MiB、运输16×8 MiB分片容量及显式130 MiB collect 上限保持上一冻结协议，未在此扩大。
