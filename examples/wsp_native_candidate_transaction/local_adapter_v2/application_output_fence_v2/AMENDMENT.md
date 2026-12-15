# v2：仅修正 SSH argv 的 UTF-8 类型

v1 源提交 517790dd25646eb926740d3096b92dd89fd0d186、实际请求提交 dd327457d1f4e43a3944911dc86a44d61c8825b1 保留。根代理观察到唯一 v1 fence job 1a27731c133-10ced-1bd22 终态 failed / exit 2，只有 preflight TypeError: cannot use a string pattern on a bytes-like object。没有 gateway intent / SSH launch 输出。该失败发生在生成 remote SSH command 的 shlex.join，源码中 ssh_once 的调用尚未到达。本条不是把原 metadata UNKNOWN 改成失败。

唯一代码差分：

- v1: remote=[ROG_PY,"-B","-c",source,f_sha,p_sha,sys.argv[3]]
- v2: remote=[ROG_PY,"-B","-c",source.decode("utf-8"),f_sha,p_sha,sys.argv[3]]

source 来自同一源码字符串的 UTF-8 encode。严格 UTF-8 decode 恢复该字符串，确保传给 shlex.join 的所有 argv 元素都是 str；原 ROG 应用程序的完整 UTF-8 字节与 SHA 未变。没有在 shell 中插入任意目标或执行用户输入的命令。

application_fence.py 仍为 11820 B / e81a6947a8ff64ae4c331653163470131830ea1e75f2a0f70ca7c6971e0e4e8f。原 OUT、所有原 request/runner/packet pins、原子 mkdir、两文件 create-only、文件/目录 fsync、三文件读取和资源预算均未改。证明只更新 gateway 身份与 v1 失败历史；数学内容未变。协议、packet、请求与 manifest 重新绑定新字节。

这是在已观察 gateway 入口失败后提出的新独立运输修订请求，key 为 wsp-metadata-application-output-fence-5177-v2；0 新 dispatch。只有根代理再次审核、发布并给 GO 后才执行一次。它绝不重放原 metadata job 1a276d4f0d9-10ced-1b637，也不改该 job 的 UNKNOWN / retirement_unknown / future fence null。

v1 原始失败回执由 root 保留，本文不捏造其完整 bytes/SHA。当前修订仅做静态字符串类型与一行差分核对，没有运行 toy/AST/SSH/ROG/model/solver/native。新 metadata context 的尚未执行 gateway 同样需要该类型修正，且其门禁协议 pin 必须更新到本 v2，之后才可冻结。
