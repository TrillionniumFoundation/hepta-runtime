# r2：有界准备、加载账与冻结原字

r1 原件保持在 Runtime tree b8169aaa4bb2f3992441ff2d19937415477d6f34 / commit 43aebd8b0f69baf1048bae82b4c38e20c4d8ff97。r2 是新源码身份，不能作为 r1 已执行的证据。Core 生成器、18个预声明样例、PROOF_ZH.md、两篇数学原文及数学独审均逐字继承；101次 native 调用、53候选/106坐标证书和所有读写计数不变。

## 修复准备入口

prepare_build.py 的 started/deadline、SIGALRM/SIGTERM 和资源限制已移至 main 入口，早于参数解析、admission、freeze、review、git 和源码清单读取。80秒使用入口绝对期限，git子调用和链接器只获得剩余时间内的局部预算；最终源码/输入回读与 BUILD_PREPARATION.json 的 fsync 仍在同一闹钟内。保存的内部报告必须与真实外部 exit 0 同时成立，不能用一个 built_not_executed 字段覆盖实际超时或失败。

源码前后不仅逐项检查 freeze.files，也核对 SOURCE_FREEZE.json 本身、prepare admission、源审、派生 Core 审查和 Core 原字。仅复制显式冻结的 source/ 文件及单独准入的 Core，不把 source/ 中任意额外文件当已绑定输入。

只读可见的 f33d8da316de8fdf27b504371f1a5310997ff548 工具链路径为：

/workspace/scratch/849732b02e3e/hepta-f33-persistent-r1

该路径是当前会话中已经真实只读打开源码的路径，不是新构建成功记录。未来 prepare 仍必须核对实际 HEAD、tracked-clean 状态、全部191项输入及实际消费源码；若宿主离线或路径不再可读，不能从历史路径推定环境就绪。

链接器沿固定 clang_capture.run_bounded：异常 finally 保持 WNOWAIT 所有权，先对原进程组执行一次终止，再回收直接子进程；若回收未确认，保留 failure/cleanup error，不重用数字PGID。Git metadata 使用标准 subprocess.check_output 的有界调用；它不含模型或 native。外层根进程仍须覆盖解释器启动和异常清理，源码内80秒不能替代真实外层观察。

## 单次纯生成入口

source/generate_core_bounded_once.py 是新增 source-only 准备入口，参数仅为新 generation admission 及其 SHA。它先核完整新freeze、独审、Python版本/可执行文件字节和 Linux x86_64 little-endian；fsync单次 intent 后，调用冻结的 generate_core.py 生成 source/moment_guard_c1.core.json。排他 generation_once 与 Core 输出存在检查禁止重放。

它不导入 HIA、worker 或 ctypes，不调用 Core verifier/编译器/ELF。成功总墙钟10秒，失败清理至多额外2秒；owner/child各5CPU秒和128MiB地址空间（进程上界相加10CPU秒/256MiB）。原生成器不启动子进程。owner 保留 child 的 WNOWAIT 状态，在信号清理后再 wait；Popen登记期间屏蔽异步处理，child在exec前解除继承的信号屏蔽。输出与冻结源回读、fsync和最后elapsed门都计入成功预算。真实退出0后才可检查派生 Core 并建立新的 build admission。

## ELF 加载与原生执行账

run_native_once.py 在目标 CDLL 前增加 target_elf_load_attempts，在 CDLL 返回后增加 target_elf_loads_completed；因此加载失败会是1次尝试、0次完成、0次native调用。只有完成1次目标加载并返回全部101次预定调用才可能通过。此账不把 Python 标准库扩展加载称作本组件目标ELF加载。

worker 的15秒绝对期限同样从 main 入口计起，覆盖读取与最后 RESULT.json fsync；SOURCE_FREEZE.json 在 native 后再次逐字比较。原生科学依旧要求根进程的新环境、ELF、最终独审与单次外部 owner 真实终态。生成阶段和 no-load build 的完成不授权101次调用。

## 当前证据状态

此r2首先保存为 V8 完整文本和不可变 Git 对象。本文冻结时没有运行新Python源码解析、生成器、Core verifier、编译器、目标ELF加载或native。宿主物化/文件fsync与Git逐blob读回分别保存独立收据；未取得的工作区物化结果不得补写为通过。当前所有模板 false，生产采纳0；旧Q29与真实checkpoint均未修改。
