# r4：通过正式文件捕获传递同一 workload

## 实际故障与修复范围

r3 的真实 job `1a2d1236ce3-5600-80c` 整体 exit 1。page 已完成 66 VM、66 native、2 次编译以及一组 acquire/release；最后 merge 的 `hia_artifact` 以 E_HIA_SCHEMA/admission 拒绝 97,914 字节的 `source.text`。这个文本是序列化 workload，**不是** 15,868 字节的 merge assembly。r3 SQL 请求已返回拒绝，不是 UNKNOWN。旧失败不修改，原始回执由 Root/HIA 另包保全；本包 history 中明确区分消息报告和原始工具回执。

固定 Hepta 329f 的正式 catalogue 对 inline utf8 规定 65,536 字符，对 path 捕获规定最多 8,388,608 字节。r4 不改变 catalogue、profile、store 或解析器。两份新冻结文件使用原 Session.json_bytes 得到：page 26,320 B、merge 97,914 B。准备只执行原 fixture 元数据构造和 JSON 序列化，没有运行 norm oracle、Core、VM 或 native。它们和 r3 原来准备发送的工作负载语义、顺序及 canonical 字节相同。

## 正常调用与读取边界

小型 FixedWorkloadSession 只在参数对象就是该次固定 workload 时，调用正常 `hia_artifact(source.kind=path)`。调用提供绝对路径、精确字节上限与 SHA；随后检查服务返回的长度、digest 和两个“无执行/程序准入”标志。其他 artifact 仍走原 Session helper，原 freeze/import/verify/emit/encoding/evaluate/adopt/acquire/release 函数不改。固定文件在 source_root 顶层，原 artifact_roots 仍只含 source_root，因此 metadata 与 qualification 的 profile 稳定身份继续逐字段相等。

原 audit guard 会拒绝没有可解释 dir_fd 的相对 open。r4 只增加一个可审的正式 resolver 例外：源码 SHA 与编译后的完整 code-shape 固定的 `hepta.hia_agent_store.capture_path/stable_read`，精确 module/global/code 身份，原 posix.open，原只读 flags，实际父 fd 的 dev/inode，以及两份冻结顶层文件的 dev/inode/size/mtime/ctime 必须一致。只允许这两个 basename，限额等于其真实长度，不允许中间相对目录或其他叶文件。SDK 自己仍完成 O_NOFOLLOW、前后稳定读和 expected_sha256 检验。此 Python audit 边界仍依赖可信解释器和非恶意文件系统，不冒称 OS syscall sandbox。

metadata 新增两次正常 path capture，先验证文件传输和 guard 可用性。它不建立 context/candidate、不编译、不跑 VM/native、不获取 lease；SDK describe/read 的实际分页数记在 journal，不能猜成零。qualification 使用新 source/run namespace、同一冻结文件和新的 Root 准入，重新完成全 90 例。

## 成本与结论

本轮成功计划仍为 180 VM、180 native、4 编译、2 acquire/release；原 r3 已发生的 66/66/2/1 不扣除或隐藏。两轮合计若 r4 成功为 246 VM、246 native、6 编译、3 acquire/release；唯一 fixture 仍是 90。metadata 文件捕获不计作目标调用。全部实际预算、WNOWAIT 清理、最终 evidence 总量门和失败保留原字不变。

原 63 完整整数输出、19 不变哨兵拒绝、8 只丢弃 scratch 的策略原字保留。自比较不能替代独立 oracle。没有 582 次真实矩阵检查、没有模型更新或模型回滚测试，不关闭 whole-A actual-domain、nested F32 forward、Brier/ACT/NDU 或端到端收益问题。
