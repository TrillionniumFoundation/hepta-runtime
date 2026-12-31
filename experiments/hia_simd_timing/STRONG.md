# Linux ARM64 的向量化对照

[首轮运行](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/52875685806/job/163696389229)确认 HIA 五个 ELF 的正文与 GNU as 一致。Rust 的 exchange 当时没有向量化，链接检查拒绝进入计时。

[新入口](strong.mjs)只改变 Rust 的交换表达式。在无符号 32 位环内，选择位为零时结果为 a，为一时为 a 加上 b 减 a，即 b。对两个输入均有效的独立列，两种写法返回值相同。脚本在编译前验证原始与改写后的 Rust 源码摘要，保留向量指令检查。GCC、Rust 与 HIA 的固定对象均在同一程序内运行。原始分支式对照仍可按 [原入口](README.md) 重放。

在新的空目录内传入原始 NEON 对象目录和绑定表的绝对路径。R 为 Runtime 工作树的绝对路径。

~~~bash
node "$R/experiments/hia_simd_timing/strong.mjs" "$O" "$B"
sha256sum -c measurements.sha256
~~~

[展开实验](../hia_simd_unroll)使用同一份 Rust 改写。单独列出训练组和留出组、每个候选方案和更快基准。按同组两个对照耗时的最小值取分母存在选择效应，固定语言的比值另报。不得把噪声造成的单组领先解释为普遍优势。
