# AI395 干净构建前的只读准入

本包只读取六个既有 Rust 1.95 工具、原 Python、130,591,844 B 完整源码 ZIP 和三项原出处文件，记录当前 MemAvailable、磁盘、CPU affinity、继承限制，以及旧工作区／已消失 cache／新任务路径的实际状态。只创建本任务 RESULTS/COMPLETE；不启动任何编译器或子进程，不读认证或 Runtime 配置。

请求已物化在 UNEXECUTED_REQUEST.json。由 root 审阅后唯一调用 H process_start。结果 READONLY_OBSERVATION_COMPLETE 仅表示观察完整；clean_build_possible_at_observation 仍是有时效的初步准入，不是编译通过。若任何旧字节缺失／不符，逐项保留实际状态而不替换来源。所有大整数元数据用十进制字符串保存。

后续 clean-build 会复核全部 11,042 ZIP 成员和 11,041 源码，只实施已审两处 lint 等价修改，保持 27 个实际测试和 strict Clippy；只使用新的 target 与 TMPDIR，不假设旧二进制或缓存存在。该后续运行不在本请求授权内。四调用仍为 A→AXIS1，Linux 构建不证明 Runtime 控制配置或 SSH 权限可从 Mac 搬移。

历史 Mac 内存准入失败、AI 旧 target 缺失失败均保留；没有降低原 8 GiB 内存和 16 GiB 磁盘准入门。资源观察不保证后续不会改变，也不证明文件系统 quota 余量。
