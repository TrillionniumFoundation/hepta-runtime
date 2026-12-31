# LOCAL 离线后的源码恢复快照

本目录保存仍在会话中保有的源码原文和恢复配方。它不是新的执行结果，也不替代已有的真实实验收据。

原始九个 shadow 文件及续接 v1 的19源和原冻结记录均原字保留在 frozen_source_v1/。preserved_sources/ 包含精确 dyadic 核与合成夹具源码、数学推导、高 hazard 诊断程序、LoopedWSP 结果说明，以及新 shadow v2 的协议和说明。当前目录没有原始 Pocket 业务数据、完整 checkpoint、episode 行数据、凭据、nonce 或完整实验 ZIP。

**native shadow 尚未派发。** 原候选的 head/dot/field96/Q16/Core/production 计数仍为0。新 source_v2 虽曾写入 LOCAL，但在最后纯来源预检期间 LOCAL 从 reconnecting 变成 offline；SOURCE_FREEZE.v2、source review v2 和 SOURCE_INPUT_FREEZE.v2 均未完成。

元数据会话57228的最终退出无法收取，不能将其当作通过。首次预检发现已认证的空日志被错误要求 bytes>0；pocket 已只将它改成 bytes>=0，所有精确SHA和归档关系不变。第二次预检在工具失联前没有返回结果。该过程不导入NumPy/ctypes、不解码episode JSON、不执行head/native。

## 恢复边界

rebuild_shadow_v2_from_v1.py 是当时实际使用的源码转换配方，要求已有frozen_source_v1以及单独恢复的新版physical模块和69-role描述。它没有包含待缺失物理模块的伪造正文，也没有自动生成准入或成功收据。

必须恢复并核验 composite_physical.py 的50672字节及SHA cb64e354f646796144344eb8ebb541de4a8b91eafb3f5a404a9a5a3a4acdb8f5，以及69-role描述15996字节及SHA ef42aff34212598fac481775fa98565488859977f8a75fe5a2ea2adbfcccb59e；再完成纯来源核验、源码冻结与独立审查，才能生成输入冻结并考虑唯一shadow执行。新高hazard字段不得替换原两个固定候选。

工具观察JSON是当时结构化返回对象的重新编码，不冒充原磁盘EXTERNAL_TERMINAL文件字节。合成夹具v1在算术调用前发生语法错误，v2修复单个括号后通过；精确核正文未变。已完成的v4数值审查和高hazard/Looped实验由各自独立证据包说明，本目录不重建它们的结果。

科学数据恢复不要求重跑模型。所有原failed/v2failed/v3failed与独立v4成功必须各自保留；原360秒方案仍为CLOSED_FAILED。已完成数据链的composite准入，不等于尚未完成的新版shadow源码准入。
