# Gamma34：两份完整保存掩码的原生资格已通过

唯一科学执行 `wsp601614-hia-gamma34-saved71433-20261218-v1` 以 exit 0 完成。使用阶段 1 同一份 ELF，没有重新汇编、发射或链接。36 次原生导出调用完成了 2 × 71,433 行；每一行的稳定标志和返回的 BP4 父动作都与冻结原件逐字一致。

| 固定候选 | 实际 native 调用 | 完整行数 | 稳定 / 未决 | 原 planning gate |
| --- | ---: | ---: | ---: | --- |
| direct | 18 | 71,433 | 71,110 / 323 | false，保持原结果 |
| autograd2048 | 18 | 71,433 | 65,463 / 5,970 | true，保持原结果 |

direct 掩码 SHA-256 为 `ae62ee5560ae02509a09be55424a3584cc638f2299de1a1825669ff556e7999e`；autograd2048 为 `5661344b39cc2cf9fff232b567d65234ff1374a7205e6ed30a7716f9298a2e14`。两臂返回的完整 BP4 动作 SHA 均为 `2fdea4188c14e79ffc9ed142061c34dc3d75a4005c1b008c03ec64982c9801f0`。

## 实际成本与累计口径

worker CPU 5.758397 秒，wall 20.197313 秒，maxrss 37,752 KiB。supervisor 从准备到收取终态的 wall 为 20.805568 秒，完成的 child CPU 为 5.782515 秒，父进程自己的 CPU 为 0.259925 秒。父级的 child CPU 已包含 worker，不能把两者再次相加。测试中保持 CPU0、child hard CPU60、父 CPU10、AS512 MiB 和外层105秒边界。

本阶段新增 Actor、H 读取、候选 head 前向、host 稳定性比较、host argmax、点积 oracle、价值 DP、优化、汇编、发射、链接均为零。日志中的 `model_weight_writes=0` 表示没有参数编辑或生产模型修改；证据目录确实写入了三份原字节 checkpoint 副本，方便重建输入。

Gamma34 自身累计为：阶段 1 的一次汇编/发射/链接和82次控制，加本阶段36次保存域调用，共118次导出调用。本计数不混入此前其他 head、argmax、cohort 或 checkpoint descriptor kernel 的独立资格调用。

这是固定语义与完整掩码的配对核验。它没有按相同 I/O、进程和资源设置重新测旧实现，因此不据这份 CPU 数字声称速度倍数。

## 证据与来源

协议 SHA：`f46b9963cc02ca396119c98a98b5372ac19a3546aca48177ceaa38c80a8bff38`。

ELF：71,848 B，SHA `160a8d6f14451966c6c6b0287b031ef577382dfded445762cce758fbbdd184a9`。

原 RESULT：2,891 B，SHA `8418f692c6f693441a4049faae09e1af0ae3694623e80d5040bf53c2279d2207`。原监督回执：3,854 B，SHA `ed57f8208ea57702baecab1f7a437a818c538a62161af8c8cfb27c80c8b20e8b`。完整 INPUTS_FROZEN 为171,600 B，SHA `73ad1fcc59b37380bf4f38696d38328df200ef498e14570a95c57024bb9750db`。

完整原始归档为2,308,232 B，SHA `71bb3420bbb5274a7a8eb6f1b9df2e20511fa00190857ec60e4cda12f8f44116`，含100份原件及一份完整 manifest。全部100原件已逐 SHA 核对，原件展开大小7,312,422 B。保存范围包含原输入组成件、三份完整 checkpoint、36份 native 输出、两份最终掩码和动作、同一 ELF、源代码与协议、调用日志和监督终态。私有值保存在 Library 完整包；Git 只发布源代码和可审计的元数据。

源码传输前两次 SSH255、一次未提交 commit 的 chunk staging 未知状态、源复制 PTY 的初始 unknown 与随后 exit0 对账均保留。源码最终通过仅复制已绑定旧字节与新源码的辅助进程恢复，完整 ZIP 与冻结 SHA 相同；该过程没有科学调用。完整归档取回共41次只读请求，其中36次成功、5次 SSH错误/原deadline失败；成功块没有重读，补读继续绑定同一 file version 与本地 inode。没有重启科学任务。

## 这一步闭合的范围

34个 u64 limb 的 HIA 整数实现已经在全部固定保存域重现原精确充分稳定条件：F32参数 L1 变化与旧/新 γ100 点积误差、F64 分数间隔、合法动作及 first-argmax 严格/弱比较一致。旧 H、实际 old-dot 资格和终端来源通过原完整 manifest 和 checkpoint 身份复用；本阶段没有重算旧资格。

模型质量准入与生产集成仍为 false。本结果没有新增 Actor、NDU 价值或泛化证据，也没有修改 direct 旧 planning=false。下一项实现目标是在已资格 saved-head MCP 研究消费者中，替换其实际运行的 Rust `exact::Screen` 稳定比较，并保持完整 generation、来源、预算、幂等和失败恢复父版语义；这项集成尚未在本阶段运行。
