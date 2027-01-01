# 固定源目录描述符守卫：v2 修复边界与证明

## 1. 修复的是实际兼容缺陷

Root 已取回 Pocket SDK metadata 原作业 1a2d096ada9-5600-58 的真实 failed/exit1 与 durable 外层，报告 worker 已回收、target native 为0。失败发生在原 329f 源读取的相对组件 open：旧任务守卫把组件按进程 cwd 转成绝对路径，因而抛 UNBOUND_TASK_FILE_ACCESS。这里仅保留 Root 提供的事实；不重建未在本包取得的完整失败回执、其SHA或历史构造器计数，不把旧失败改成成功。

固定原件：

- TrillionniumFoundation/Hepta commit 329f2fa161091262ae6f24bff91256a66047e4f5。
- hepta/hia_loaded_source.py：10098 B，SHA256 5a87d223045d7d1f0042b0ccccbd1e38bb5f5619c5fa15115246a01406cc6781，Git blob d58b73d0101ed1e9f944be131c52ecb6dab37174。
- 该原文件没有修改。它用 posix 模块别名逐级打开绝对源路径，目录和最终文件都传真实 dir_fd；不是 pathlib 按 cwd 打开。
- CPython v3.12.3 Modules/posixmodule.c（官方 blob 8fce40bb6867830ad0af8a7b0ab7c77f548b2d2f）的 open 审计载荷只有路径、mode、flags。flags 已含平台追加的 CLOEXEC；dir_fd 仍仅供后面的 openat 使用，不在审计事件中。因此单凭 event path 不足以恢复对象身份。

本包没有运行修复、任何 fixture、Python AST/代码编译、服务、VM、编译器或 native；已进行的只是读取固定源、写出新文本、字节散列与 Git 原字保全。

## 2. 新守卫不包装或修改原 SDK

bound_open_guard.py 在旧任务根 Python audit 范围内增加一个精确的原函数入口。既不覆盖 os.open，也不覆盖 posix.open；原加载器、注册/代码比对机制、服务、store、lease、数值守卫全部保留。

安装时先从已有 SHA 闭包读原加载器文本，对其执行一次 Python compile，取唯一 _open_source_without_symlinks 的递归 CodeType 形状。compile 不执行模块，不导入 Hepta，不产生 HIA 程序或编译产物。后续审计比较代码参数、字节码、名字、常量、嵌套生成器、路径与行表等，不只比较函数名。

这一次预备 Python 编译有独立 attempts/completed 计数；原构造器 discovery 内置例仍可能发生正常 HIA parse/verify，不能声称 metadata 的所有解析均为0。target emit/VM/native/lease 仍必须为0。

## 3. 相对打开许可如何确定

每个相对 open 事件必须同时满足：

1. 直接 Python caller 是上述固定绝对路径中的原函数；其当前模块、全局命名空间和函数 code 对象对应真实 sys.modules 条目，代码形状等于独立编译的冻结文本。
2. _source_io 仍是原 posix 模块，posix.open 仍是安装守卫时的原对象。没有在任意祖先栈中寻找一个相似函数来授权。
3. caller 的 raw 是冻结 compiler 内某个 .py 文件的完整绝对路径，components 精确等于该路径的组件列表；不能由 basename、后缀或用户布尔授信。
4. caller 的 directory_flags、source_flags 与原 Linux只读/no-follow组合精确一致；实际事件的 mode 和 flags 也逐一核对。
5. caller 的实际 parent fd 经 fstat 得到目录 dev/inode/type。它必须唯一对应这一个冻结源路径的一条预先核过的祖先。固定源码证明此次 posix.open 的 dir_fd 正是这个局部变量；这补上审计事件本身没有携带的参数。
6. 目录分支只能打开下一祖先，且使用 O_DIRECTORY|O_NOFOLLOW；dir_fd 下 no-follow stat 的身份须与预核祖先一致。
7. 最终文件分支只能打开完整冻结路径的那个 basename。父目录身份、regular-file dev/inode/size/mtime_ns/ctime_ns/type 均须与预核原件一致，且仍用原只读/no-follow/nonblock组合。
8. 初始绝对根目录 "/" 也只接受原函数第一步和原只读目录 flags。

由此，源函数对同一个目标的每次打开都被归纳为固定祖先链；最终 relative leaf 不会被误当 cwd 下的同名文件。文件内容继续受原输入前后 SHA、原源快照及原执行代码身份检查约束。

## 4. 不放开的边界

所有其他 Python 相对路径 open 都拒绝；并不因 O_DIRECTORY、.py 后缀、某个组件名或当前工作目录碰巧存在而通过。任务根内原先的广泛 p.is_dir() 例外已删除，绝对目录仅能是已核固定祖先或本次可写输出/store。冻结文件和 compiler 树的写打开始终拒绝；含任务根歧义组件的路径不能借 out/../source 获得输出许可。

缺失 pyc 探测仅限从冻结 .py 推导的本解释器缓存路径，且 lexists 为 false；允许后仍由原 OS 返回 FileNotFoundError。已有未绑定 pyc、dangling symlink和任意新增路径不属于该例外。

现有 task 外绝对 runtime 访问政策没有扩大。本守卫不是 OS syscall sandbox，不声称认证任意 C扩展/syscall、任意现成 fd、已被篡改的解释器/模块或敌对并发文件系统。原加载器自身也限定新可信 Python 进程；本修复保留该前提。预检查和打开之间的敌对文件替换不能仅靠 Python audit 变成完全原子的对象能力安全证明，故不作此类声明。

## 5. 源与物理计账

目录身份和源文件集合只从冻结闭包导出；目录上限8192，compiler .py集合上限492。准备和每项扫描受既有阶段绝对期限约束。没有新增 scientific phase 或运行次数。

新增审计计数分别记录 root/directory/leaf 许可尝试、相对拒绝、已绑定绝对目录打开和预备 Python compile。许可尝试不冒称对应 OS 打开已经成功。失败回执保存这些计数快照；成功仍要求旧 unbound_task_refusals 与 frozen_write_refusals 都为0。

service_constructor_attempts 只在原 HIAAgentService 调用前加一，completed 只在真实构造器返回后加一。选择器导入或原源注册在此前失败时两者维持0；构造器部分失败时是1/0，不能宣称它从未开始或已干净关闭。历史 v1未记录的计数不由这个新字段倒填。

Pocket 保留0/4/10 target原生上限、原4 reference资格、原30/60/40秒成功期限及原外层清理预算。threshold 保留0/26 target、24 reference、原30/90秒成功期限及原外层清理预算。两者使用不同的新 v2 任务根、新source freeze、新source review和Root admission；没有自动串行推进或复用旧失败/UNKNOWN请求。

## 6. 证明与实际资格分层

OPEN_GUARD_CASES.json 是预声明的正反条件表，尚未执行。源码静审不能代替新宿主物化、实际 metadata 终态或后续 code qualification。当前所有 scientific_execution_admitted 字段仍为 false；新 freeze 不消除旧真实失败，也不授权 Root 之外的派发。

本修复不变更两subject共四次资格native调用、十次事务的候选、parent预算、代码页、SQL/CAS、恢复次序；threshold 的理想 law/issuer/Core、24 reference+26 native范围也不变。原五个非A因子包括 B；旧协议把 B另加到“其他五个”是文字计数问题，v2正文明确共五个，不改变六因子核查实现。

## 来源

- https://github.com/python/cpython/blob/v3.12.3/Modules/posixmodule.c
- https://github.com/TrillionniumFoundation/Hepta/blob/329f2fa161091262ae6f24bff91256a66047e4f5/hepta/hia_loaded_source.py
