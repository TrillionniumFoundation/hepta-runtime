# 改动前的 ARM64 ABI 观测

[Runtime 90e012f6 原始作业](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/52863429744/job/163651877297) 使用 Linux AArch64 Neoverse N2、g++ 13.3.0、rustc 1.100.1。编译参数见 [bench.sh](../../hia_flow_plans/bench.sh)。[采样记录](samples.txt) 从日志提取全部 300 行，去除时间戳，保留 LF，SHA-256 为 `f480a18371ef523a05f9153f257595ab370a19d7ca63e5304de5bcb424d79daa`。[机器字](disassembly.json) 取自同次 objdump，从各符号首条指令到 RET。

每行依次是函数、输入分布、组号、轮换号、校验和以及五个耗时，单位纳秒。五列依次为显式计划、原 typed、原 flow、Rust、C++。每列包含间接调用和循环，共 131072 次调用。六组内分别取五次中位数，再取各组配对比值的中位数，方括号内是组间范围。可在本目录用 `python3 ../../hia_flow_plans/summarize.py <samples.txt` 重算。

```text
HIA-BENCH flow_mix random 1.7664ns typed=0.2670[0.2631,0.2703] flow=0.3146[0.3096,0.3184] Rust=1.0000[0.9926,1.0072] C++=1.0000[0.9925,1.0071]
HIA-BENCH flow_mix predictable 1.7664ns typed=0.3470[0.3459,0.3478] flow=0.4253[0.4246,0.4255] Rust=1.0000[0.9928,1.0001] C++=1.0000[1.0000,1.0001]
HIA-BENCH flow_exchange random 1.7665ns typed=0.0201[0.0198,0.0203] flow=0.0223[0.0219,0.0226] Rust=1.0001[1.0000,1.0001] C++=1.0000[0.9928,1.0000]
HIA-BENCH flow_exchange predictable 1.7665ns typed=0.0201[0.0197,0.0202] flow=0.0223[0.0218,0.0225] Rust=1.0000[1.0000,1.0074] C++=1.0000[1.0000,1.0002]
HIA-BENCH flow_logic random 2.0609ns typed=0.0878[0.0876,0.0880] flow=0.1001[0.0990,0.1009] Rust=1.0000[1.0000,1.0063] C++=1.0000[1.0000,1.0062]
HIA-BENCH flow_logic predictable 2.0609ns typed=0.0969[0.0955,0.0996] flow=0.1047[0.1001,0.1076] Rust=1.0000[1.0000,1.0060] C++=1.0000[0.9920,1.0060]
HIA-BENCH flow_saturate random 1.7664ns typed=0.3138[0.3059,0.3207] flow=0.3475[0.3332,0.3515] Rust=1.0000[0.9999,1.0073] C++=1.0000[1.0000,1.0073]
HIA-BENCH flow_saturate predictable 1.7664ns typed=0.5309[0.5271,0.5332] flow=0.6667[0.6629,0.6716] Rust=1.0000[0.9999,1.0074] C++=1.0000[0.9998,1.0073]
HIA-BENCH z random 1.7731ns typed=0.7449[0.7417,0.7486] flow=0.8604[0.8510,0.8644] Rust=1.0037[0.9902,1.0084] C++=1.0000[0.9926,1.0085]
HIA-BENCH z predictable 1.7666ns typed=0.7442[0.7395,0.7536] flow=0.8572[0.8517,0.8637] Rust=0.9999[0.9914,1.0075] C++=1.0000[0.9927,1.0076]
```

显式计划相对两个 HIA 原路径更快，在这套间接调用中与 Rust 和 C++ 接近。z 与 C++ 的指令字相同。饱和加法和 logic 比两个对照各多两条。间接调用开销可能掩盖差异，后续分开测量依赖链、独立链、直接调用和批处理。
