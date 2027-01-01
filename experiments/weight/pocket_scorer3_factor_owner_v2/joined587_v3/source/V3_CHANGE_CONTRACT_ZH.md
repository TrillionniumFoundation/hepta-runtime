# 587 v3：精确 fd 身份门与直接审计入口

## 1. 已观察到的失败

v2r2 原任务 1a2d28ce8b5-5600-18da 已完整失败，exit 1。通过正常 H 文件只读接口独立取得的 stderr 为 5,044 字节，SHA-256 2239106a9c546fb5879f716f9eeeb5a00aeec8e100cbeead5a79727d9ff8f99d。它显示 _open_source_without_symlinks 调用 PairedOpenGuard.audit，再由 super().audit 进入 BoundOpenGuard.audit，最后拒绝 OPAQUE_RELATIVE_OPEN_NOT_AUTHORIZED。

原基类的 sys._getframe(1) 因额外包装帧取得了 PairedOpenGuard.audit，而不是真正执行 posix.open 的 loader 帧，故 source_frame 不匹配。拒绝符合原权限规则；接线未保留原调用深度。实际 loader 的路径就是同一个冻结 compiler_329f，不是遗漏第二个 compiler 根。

原成功 fullnorm582 直接注册继承的 audit，ImageOpenGuard 不覆盖该方法，因此没有包装帧。v3 恢复直接事件入口，不修改 SDK、posix.open 或原 loader，也不在守卫外提前导入它们。

Root 已独立确认原 parameter/norm constructor attempts 都为 0、journal 为 0 字节、三份 SQLite 字节未变；完整 92 成员私包另行保留。这不等于没有 import、数组读取或 receiver 构造。新版本不重演或清除旧身份。

## 2. 唯一权限实现差异

新 PairedOpenGuard.audit 直接包含原 BoundOpenGuard.audit 完整方法。V3_AUDIT_METHOD.diff 展示全部原 80 行及新增 6 行；删除 V3_AUDIT_DERIVATION.json 的 sole_inserted_text，剩余方法与原件逐字节相同。

六行表达已有可变范围：固定 parameter_root 子树与固定 owner_db_path 本身、-wal、-shm。没有新增根、文件或相对路径例外，也没有祖先帧搜索。原加载器的 code shape、module namespace、locals、祖先 fd 的 dev/ino、精确 flags、叶身份，以及六张 image 的 stable_read/capture_path 认证方法全部继承不变。

直接注册的方法中 sys._getframe(1) 是真实 open caller；该帧直接传给原验证方法。未知相对路径继续拒绝，不在调用栈中寻找一个表面可信的祖先。

## 3. 绝对例外插入顺序

执行顺序保持：拒绝 socket；忽略非 open；原 fd caller 精确认证；拒绝所有其他 relative；拒绝不规范 task 路径；拒绝冻结文件及 compiler 域写入；原域外运行时规则；允许冻结只读；然后才是已有第二 store/owner 的绝对例外。其后仍是原输出/服务目录、冻结目录、缺失 pyc 探测及最终 unbound 拒绝。

所以冻结 artifact 即使位于第二 store 内，也不能利用可变目录绕过写入拒绝。param/../other、任意 relative basename、错误 fd、错误 code、错误 flags 都不能到达新例外并获授权。对已固定的绝对 mutable 范围，接受集合保持原设计。

这仍是可信 Python 任务审计边界，不是系统调用沙箱。原可信解释器、不可变源码及非敌对文件系统前提不变；没有扩大对 native/C I/O 或任意 monkeypatch 的认证范围。

## 4. 方法全局名与导入身份

| 名称 | 新模块绑定 |
|---|---|
| os | import os |
| sys | import sys |
| Path | from pathlib import Path |
| require | from bound_open_guard import require |
| directory_identity | from bound_open_guard import directory_identity |

后两函数来自未改的冻结原 guard；并非假定基类函数的全局变量会自动进入子类模块。其余名称是标准 builtin：PermissionError、isinstance、str、bytes、len、int、any、bool、ValueError、BaseException、OSError。self 方法/属性来自原初始化与继承链。SDK、audit hook、sys._getframe、posix.open、importlib 均未替换。

## 5. 新身份、原算法与资源

source、metadata、run、scope_key、stage_key、decision_key 和 provider idempotency 均用新 v3 身份。v1 失败、v2r1 未执行草稿、v2r2 实际失败保持历史原字。schema v1 只是兼容结构标签；SOURCE_FREEZE.revision=3、精确 SHA 与路径区分本版。

另两处 Python 改动仅为 Boundary 身份常量及 metadata 新 stage key。controller、worker、supervisor、SQL baseline、参数 profile、原 owner/FixedPlan、578 页与 4 merge 的 582 路径、5 次参数调用均原字不变；总上限仍 587。

原预算保持：600 秒成功、608 秒绝对清理、H 610 秒；worker CPU 550/551 秒和 AS 4 GiB，owner soft CPU 15 / hard 551；实际 1 CPU、MemoryMax≤1 GiB、nice≥15。metadata 独立 45 秒、CPU 30/31、AS 256 MiB。stage/restore/postcommit、未知状态、释放、恢复和最终封存门不变。

v3 的 ROOT_ADMISSION.template.json 绑定新 freeze，修正旧模板遗留的 v1 摘要。所有许可仍 false；模板不能代替真实 Root admission。

## 6. 当前核验与准入边界

本地 executor 离线。本次只做纯 V8 字符串派生、唯一插入消去、长度/SHA 与 Git 原字校核；没有 Python AST、guard 安装、SDK、SQL、VM/native、模型或 H process。

Root 新 stage 必须先核全 payload、严格相对路径与每份 Python 的 ast.parse，再 create-only/fsync/readback。独审另核完整 diff、全局名和插入顺序。此后仍需 v3 实际 metadata、当前三库/输入再绑定和唯一实际准入。源码通过既不改写 v2 失败，也不承诺新运行必成功。
