# HIA 原生 Q32 递归值数值核心

本增量把当前 private-ci 的有限路径递归数值语义移植为 HIA 原生函数：`wsp_recursive_value_q32_v1`。公式为 U[i]=clip(instant[i]+RNE_Q32(discount[i]×U[i+1]))。保持最近数、平局取偶数舍入、全i64状态范围、0到1折扣、1到512事件及投影计数。

源码依据、64位精确分解、有符号溢出处理、舍入误差界和一般单调递归的政策改善条件见 MATHEMATICS.zh.md。SOURCE_BINDING.json 记录被移植 Rust 数值规则的固定提交与源文件身份。入口只接收数值路径；完整目标、偏好、事件唯一性、来源与权限检查仍由现有 NDU owner 承担。

## 已执行结果

477/477个实际原生调用与独立 Python Fraction 参考完全相等，包括18个拒绝输入、384条覆盖全i64范围的随机路径、半整数舍入、正负加法溢出、全正/全负界和512事件边界。输入页设为只读，输出完整字节、前后canary及ABI高字全部核对。无效末尾事件也在任何输出写入前拒绝。

编译器固定为 Hepta `10ffde1cc407f6779fb42a575ddc14edc8a14b95`。通过Python前端解析为canonical Core、HIA直接机器后端和GNU ld得到26024字节x86-64共享库，SHA256 `f4a5d17066d8406b3f543dead992954114c58e2632fa3bf721816074dd1d9ff3`。没有把C/Rust重编译为这个HIA产物，也没有宣称编译器已自举。

v2进一步绑定共用builder、native调用器、干净编译器tracked源码及实际加载模块，保持同一HIA二进制。v2 CPU 2.3519秒、wall 5.9501秒，477次原生调用合计63.583毫秒。首次v1同样477通过，CPU1.2197秒、wall3.0760秒；两次均保留，不把重复资格检查算成模型训练成本。

## 复现

在该目录执行 `python generate.py` 生成固定HIA源，再运行：

```sh
python qualify.py --compiler /absolute/pinned/Hepta --output /absolute/new-result-directory
```

资格运行在新目录中保存全部输入、参考输出、完整机器产物和调用日志。公开提交包含源码、协议、结果、环境及加载模块身份，全部生成输入均为数值功能检查，不是交易或模型质量证据。

这关闭了递归值的原生数值核心；完整生产NDU profile、模型质量评估器、跨cell目标组合和live MCP路由仍需实际集成。现有HIA均值优势符号门不能直接冒充非线性递归NDU门，必须由真正声明的递归算子生成对应优势并绑定来源。
