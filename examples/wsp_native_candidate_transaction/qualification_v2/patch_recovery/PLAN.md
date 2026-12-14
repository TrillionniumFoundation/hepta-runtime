# WSP18 原镜像丢失后的单次恢复

已有 controller 构建与其镜像不重建。此次仅恢复旧 WSP18 `word_patch.so`。

2026-12-14 有界只读搜索 `aed92932ae5b32f3fb921b1887a8e7c05cc616c639db19afcd2c69da60e29c45` 在本任务 ROG 持久根遍历 1,221 项，0 结果；不扩展扫描他人目录。旧本机 `target/r1` 已不存在。该结果不证明其它主机也没有副本。

输入是原已发布 8,515-byte HIA 源（SHA `9ce705488ea9c2701b91b73695c66d9fbfc1f816729d1fdaaa30488fe2f4665d`）、原构建回执与原资格，不重做 authoring 或测试。固定编译器 commit `4eb5d1242f49745f5bceb2134e2db5f189952478`，校验相关工作树与原 gcc-14 driver、flags、ABI。单次 shared build API，内部 object/link 如实计入；0 独立 object API、0 native、0 model、0 solver。

原 compiler 的 `/tmp` checkout 也已丢失，启动前须恢复该固定 commit；不允许换 commit 或解除校验。本机 linker driver SHA 已只读核为原 `a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f`。恢复 compiler 是源文件准备，不得把它算作已完成构建。

请求预算：1 CPU，1 GiB 地址空间，CPU 120 s；外层 hard wall 180 s，单一 child process、独立新 target 与运输 claim；超时杀其 process group 并 reap，失败/未知不自动重试。科学执行仍待根单独 GO。

成功条件是输出 27,632 bytes 且 whole SHA 恰为原 `a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225`。不匹配则是新 image，拒绝沿用旧资格。精确匹配后才复制原 `build.json` 作为历史身份供冻结 patch backend 读取；此次真实 emission 另记 `RECOVERY_BUILD.json`，绝不把旧 build output 路径和时间伪作新构建记录。原资格报告不变、不重跑。

这项必要产物恢复与下一阶段真实三路径事务资格分开封账。没有完整恢复成功身份时，不启动事务资格。
