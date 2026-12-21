# desktop 新宿主的六次固定资格

本阶段只调用已保存 ELF，使用原资格的六套纯合成 wire/header/expected 原字。没有真实参数、模型、owner、编译器、assembler或新数学参考。旧工作区资格不自动视为 desktop 资格。

固定顺序为 box 的42坐标边界正例、非格点中心空盒、非有限中心拒绝，以及 R4 的单坐标恰好4、紧邻大于4、错误header拒绝。前者 status8允许scratch/部分行变化但完整magic为0；结构拒绝要求完整输出哨兵不变。R4内/外都必须完整计算196，status0与within分别验证。每次保存所有三个完整guarded buffers的前后原件、完整输出与3份FENV快照；FENV准入核MXCSR/x87控制字，完整快照另供观察，不能推广为一般浮点环境证明。

总计6个native意图/返回、2次ELF载入、18次fegetenv、6次fesetenv。第一例失败即停止后续；不重试、不换key重放。单核CPU47/nice19，worker CPU硬限30秒、地址空间1GiB、wall45秒；父CPU10秒/地址空间256MiB。父限在fork后的父分支设置，子进程可设自己的30秒硬限。等待和解析异常仍保留终态；非零exit、未回收、剩余group、parse_error或不完整计数均不能准入。

63个纯输出/终态检查及两个实际fake-child拒绝已通过；发现父CPU在fork前设10会妨碍worker设30后，原版本保留，再运行两个只覆盖此修复的fake-child，均实测子限30秒/1GiB及parse_error→UNKNOWN的持久拒绝。测试子进程不是原生kernel，全部HIA调用0。原六个合成native尚未执行。

宿主identity固定实际Python3.12.3、ctypes、libffi、glibc2.39和loader的SHA；这不是完整OS可复现性声明。原ELF只有abort/memset@GLIBC_2.2.5外部依赖，经readelf静态核验。实际artifact四调用另有独立协议、准入与成本，本阶段成功不代表其已执行或收益通过。
