# inverse-add64：48 项原生资格准备（SOURCE_ONLY）

这里保留冻结的生成文本、监督源码、完整协议与请求。发布时 **48 项资格尚未执行**，没有新增 HIA parser、machine emit、link、reference 或 native 调用；准备不等同计算正确性资格。

已完成且只完成一次获准的 `source_text`：HIA 43,949 B，SHA256 `4eb0629903bf662c1d856b0fe7bed84b8df1fd78f802e3c16a2242ebe811da46`，CPU 0.024902093 s、wall 0.034282185 s。按文本结构记为 10 函数、72 块、436 操作；没有用这些文字计数冒充 parse 或机器证明。

## 数学和接口范围

`wsp_inverse_add64` 接收有限 binary64 原字 `t,c`，要求绝对值严格小于 `2^508`，给出 IEEE RN-even 加法 `RN64(x+c) >= t` 的最小数值 binary64 阈值。内部在 `2^-1075` 格上使用 26 个 u64 幅值 limb 和单独符号，完整保留 sticky；数值 ±0 合并，最终零字规范另列。六字 FFI ABI 对应 input/output/workspace 三个独立借用缓冲区，长度 64/64/832 B，完整 u64 返回包含 wrapper 和 Core 状态。

这条路径服务于已保存 all147 的 18,117 次宿主 inverse-add 缺口。当前 48 固定例不等于那 18,117 次真实输入已原生完成，也不代表全输入机器 refinement、完整 planner、模型质量或 NDU 通过。

## 唯一拟执行合同

32 接受与16前置拒绝；前16接受例有事先给定的阈值原字。最多1 assembly、3 verifier、2 emitter（显式与compile内部）、1 shared compile、2原linker子进程、48 independent-reference与48 target。完整 public exports 同时约束 `ip_bitlen64` 和 `wsp_inverse_add64`，不外部调用helper。

CPU soft/hard 30/31 s、worker alarm40 s、父 wall45 s、AS1 GiB；三条raw流总1,778,688 B。worker总7 MiB、execution总8 MiB、claim另64 KiB；逐文件上限求和已写入协议，不依赖压缩率。计时分辨率不足时不得解释为无成本或速度优势。唯一实际请求必须经根节点审阅后派发，失败或UNKNOWN不自动重试。

主机10件与任务私有文件分开绑定：平台解释器UID65534及自身模式是真实来源，不套用任务UID1000/0600规则；99件编译器源码沿用已资格H26原字。没有更新或激活live服务，也没有故意崩溃、信号或故障注入测试。

## 来源、修正与保全

生成器v2完整来源位于同仓库 `d6400b24ee140d5bb46323666ce808209a6e59ef`、目录 `experiments/weight/hia_inverse_add64_20261221_v2`。它仅将 `next_select` 块重复SSA比较结果名从 `negative` 改为 `raw_is_negative`；v1原件及独立审阅保留。本目录的新驱动包含完整从原H26差异和拒绝参考原始返回的逐字验收。

完整准备ZIP：`Hepta_HIA_Inverse_Add64_48_Preparation_20261221.private.zip`，2,367,065 B，SHA256 `ceef3c35d503bce96ab046af6b6e1a371e5b3fa2e1ca47ccaec6a293a39cc8ed`，160成员。Library ID为 `libfile_fde3_f-a8064f44abac81918d76c76b9ce3a129_8da960a3c0b48191a74898256d846263`。本目录保留原回执；宿主二进制仅记录精确pins而未拷贝进入ZIP。

此前ENOSPC仅留下零字节未执行脚本，文本生成intent尚未建立；它作为源准备失败保留，未增加任何科学调用。本次发布的完整文件白名单、原字SHA256和Git blob均列在PUBLICATION_MANIFEST。
