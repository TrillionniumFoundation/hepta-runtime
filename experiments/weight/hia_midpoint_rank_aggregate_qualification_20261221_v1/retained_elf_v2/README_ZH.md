# HIA midpoint / rank aggregate：V1 编译成功、资格前拒绝；V2 复用 ELF 的冻结请求

本提交保留完整 V1 失败事实，并公开随后冻结的 retained-ELF V2 源码与请求。V1 的 40 例资格没有运行；V2 的实际结果应由后续独立终态报告确认。

## V1 已完成事实

V1 正常退出 1，原因是 harness 只允许 `abort` 导入，而实际编译器对标准 `buffer.fill` 发出 `memset`。编译记录已声明 libc memory functions 及 loader/libc 的可信运行时前提。实际 assemble 1、verify 3、emit 2、compile 1；linker 版本查询与 shared link 各一次成功。factory、reference、ELF load、target 都为 0。完整 collection 为 true，unknown 为 false，无 cleanup。

实际 ELF 71,696 B：`d2297490ebea69fbda179a3ebbdbbf2072c5af1690281a0583608806de6a1712`。RESULT 4,544 B：`9d1a82be2b6cbe5f9ec71c85f410091213a15a1b0ef7b0cfc5ec383dda20b21a`。LAUNCH_RESULT 2,180 B：`d463fa98c7c791aafbd60b3640bc22ec3fa5bb1c53d7b75bce1d13caadae8b62`。

成本：parent CPU 0.347439097 s，wait4 child CPU 1.743956 s，合计 2.091395097 s；child wall 1.850647190 s，launcher 终态前 wall 2.111868532 s。worker 自身 CPU、compiler CPU 及 linker 子进程属于该总量的包含项，不能再次相加。0 个目标调用是明确的实际计数，不代表本轮没有构建或监督成本。

完整失败包 39 成员，834,996 B，SHA256 `f10e4a3d31a06343e08061ff8e87700b68bd502c31e1b926596ee4245146983e`；Library `libfile_fde3_f-52cba3a0e45481918323543f48d847c0_8da960a3c0b48191a74898256d846263` v0。包括完整 ELF、object/text/Core、原 claim、父子终态、root 工具回执/准入、完整原准备 ZIP 与 Library 回执。after-only 全字节核对覆盖实际 22 文件；原父 manifest 的 19 个 payload 另有精确原计数。归档首次读取 claim 目录时的 IsADirectoryError 也保留，原失败和编译结果没有改写。

## V2 精确差异

新 key `wsp601614-hia-midpoint-cut-aggregate40-retained-elf-20261221-v2` 保留原目标源码、独立参考、40 个预定案例和全部期望字。仅把新编译阶段替换为已保存 ELF 的身份绑定与原字复制，显式要求导入集合恰为 `abort, memset`，禁止导入编译器包。新 source_text、assemble、verify、emit、compile、linker 均为 0；一次 factory、40 reference、24 cut + 16 aggregate target 是尚未消费的目标预算。

六处清零来源、先验长度校验及固定 libc 身份见方法与 CORE_FILL_SITES。成功路径源码推导 46 次 libc memset，未插桩；不能称零外部 helper。0 次直接调用导出标量 helper 只指 `ip_bitlen64` 没有单独调用。最大单次清零10,400 B，完整 output/workspace/canary/fenv 门不变。

新正常请求仍为 CPU30/31 s、AS1 GiB、子 alarm40 / 父45 / 外55 s，worker8 MiB / 总保全32 MiB。完整帧流三份各513,024 B；120 mappings、162 get / 80 restore、完整u64与MXCSR、167 durable events逐项检查。230 个输入共33,041,694 B在冻结时完整逐字/权限核验。

冻结协议 SHA256 `0c1bf1e496e80b71ece49b7eb416736c7150411580527d9ca8b0a9044afd9d7b`；请求 SHA256 `d70148a4259cce1e381a042949483341eb50b6d901c02a0dd47ae3189b485804`。准备完整40成员 ZIP927,281 B / `515b32ef62972c6c4344e492884c47aee6391c33edaf4efaa536f777d2f0c16e`，Library `libfile_fde3_f-92113213c9f88191b09916cea3cf08a4_8da960a3c0b48191a74898256d846263` v0。

以上仍是有限功能资格的准备与来源说明。它没有证明真实9093 q范围、真实数据全部N生成/全局聚合、完整planner、全输入机器精化、live MCP、质量/NDU或生产采用。
