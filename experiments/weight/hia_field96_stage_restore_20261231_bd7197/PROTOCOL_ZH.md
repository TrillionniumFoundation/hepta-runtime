# F32 2×48 条件字节 stage/restore：独立原生资格 V1

## 边界与身份

本组件只操作调用者新建的隔离buffer，输入为既有真实parent和旧已拒绝mixed-sign字段的原字节。没有新模型候选、神经前向、训练、质量筛选或生产采用。不会调用installed HIA source/candidate/emit/evaluate，也不改变任何profile或环境选择器；原installed v9 UNKNOWN保持原状。

固定ROG工具链 /home/qian-qi/chain-v48-849732-hepta-f33d8da-r1，commit f33d8da316de8fdf27b504371f1a5310997ff548。此工具链的类型名为mutbuf，**不是writebuf**。hia_opcodes.py将view定义为{readbuf,mutbuf}，buffer.load(view,usize)可读两者，buffer.store仅接受mutbuf；direct native源码有对应逐字节load/store。本次要用正/负Core探针和实际目标比较分别核验这些边界。

本原语称“条件字节替换/恢复”，不称硬件原子CAS、并发事务或崩溃恢复。调用者必须提供真实有效、大小正确的存活分配，对target在整个同步调用期间串行独占，并使read-only输入不被同时修改。native ABI虽检查数值范围与可写区间重叠，却不能证明指针来源和存活性。写循环若被进程中断，可能留下部分字节；持久journal、版本锁、owner采纳和崩溃恢复均不在本任务内。

## 固定接口与两阶段行为

入口field96_replace(expected:readbuf,desired:readbuf,target:mutbuf)->u32。外部ABI每buffer为(pointer,u64 length)，返回u64高32位ABI状态、低32位Core状态。调用者提供三个不重叠分配；本资格除专门ABI拒绝控制外均使用真实独立分配及16字节两侧canary。

三个长度必须都为384字节，对应行优先little-endian 2×48 F32。export最大extent为385，以便长度385进入Core长度门；386专门验证ABI extent拒绝。

1. 全部长度先检查。不等于384时返回1，没有buffer读写。
2. 对96个32位原始字完整扫描。每字由四次byte-load按little-endian组合；比较target当前字与expected，包含signed-zero位模式；检查desired和current的exponent是否为255。整个扫描不执行store，错误累计为bit flags，不在首错后开始写。
3. 只有全扫描flags=0时才进入唯一write_byte block，复制desired的全部384个原始字节至同一个target；正常结束返回0。没有浮点减法、delta补偿或host代写。
4. restore使用同一入口，expected为实际已stage字段，desired为保留的parent原字节，target为同一个隔离分配。再次检查实际current后复制parent原字节，要求最终完整SHA和字节全部等于parent。

| Core状态 | 含义 |
|---|---|
| 0 | 所有预检通过并完成384字节写入 |
| 1 | 至少一个长度不是384 |
| 2 | 至少一个expected/current原字不匹配 |
| 4 | 至少一个desired字是Inf/NaN |
| 8 | 至少一个current字是Inf/NaN |
| 组合bit | 同时出现相应错误，仍不写 |

current有限性是额外的保守存储门。expected若在成功路径与有限current全字相同，自然也有限。全零、负零、subnormal及有限最大幅度均应接受；无需F32算术支持。该原语不检查读出中心化、任务约束、预算、NDU或质量，旧已拒绝字段可通过字节stage不表示它被质量采用。

源级不变量：预检offset从0起每次加4，只有offset<384进入load，最大offset+3=383；完整扫描正好96字。唯一store位于flags=0后的write循环，写index从0至383。该源级论证和有限native检查不被冒称任意HIA lowering的普遍精化证明。

## 输入绑定

INPUT_FIELDS.json为固定POSTERIOR_FIELDS_V1.npz的四个数组原字节快照。原NPZ SHA为b8b2231e129099fe51d1b8320aa10b37bef7b3b32fd7faf8a6a9b8973c9c5ade，来源commit 0a388cfbdf00ccbcd9adc0450d42b63611de8180。使用Python标准库解析NPY头与payload，没有导入NumPy或运行模型。

- hcsn_prior：e003236f2fa032efb1db42c48a240243e7f4369ff77161ad1554c90fae6f87f5
- hcsn_posterior_probe：d6da1a416a44e6f2fa7817b587db7cb6643c78e84f2d2291a33ea6c55d0df8cd
- ewma_prior：34ab9a89305be149b0f6ef73bc2b65a68261d66ffa68f72c11f96aa89fb22e6c
- ewma_posterior_probe：0d9a565cc8f317fccbfc24187752a1ce0c9e68dcd6b4d54fabab70a245c617c7

非有限、位差及边界值仅为预定存储语义fixture，不是训练出的新候选，不进入模型评价或生产。

## 预定有限控制

共230次native调用，其中227次进入Core，另外3次预期在ABI拒绝；41次独立Core VM同输入对照。无随机fixture、优化或模型调用。

- 两种表示各做同一分配的stage、stale-parent拒绝、原字节restore、stale-candidate拒绝，并各做一次原字节no-op：10次。
- 对全部96个字分别改变current最低位，expected仍为parent：96次，逐次检查拒绝和target完全不变。
- 对全部96个desired字分别注入qNaN：96次；末字失败必须保持此前所有字节不变。
- desired/current分别覆盖正负Inf、正负signaling NaN、正负quiet NaN，均在末字：12次。
- 三个参数分别测试长度0、383、385：9次。
- signed-zero期望字不匹配：1次。
- ±0、±最小subnormal、±最大subnormal、±最小normal、±最大finite、±1的固定96字fixture stage及原字节restore：2次。
- 同时mismatch、desired NaN、current Inf：1次，预期flags=14。
- expected/target、desired/target重叠分别触发ABI_ALIAS=4；386字节输入触发ABI_EXTENT=1：3次。这些仅为合法分配上的数值重叠/extent拒绝测试，不伪造任意无效指针。

Core状态预期计数：0:8，1:9，2:101，4:102，8:6，14:1。VM覆盖真实正逆循环、全部长度和IEEE特殊类以及位置0/47/95的位差/NaN等41例；其余native拒绝例仍逐项对照独立byte oracle。

每次真实native调用前记attempt并flush；返回后保留status、输入/前后target SHA、实际输出hex、canary、源不变和有限Core VM观测。任何失败保留已有批次、当前失败项、原日志和非零终态，不覆盖重跑。外层若发生崩溃，不能把缺RESULT解释为通过。

## 执行与成本

先保存SOURCE_FREEZE.json和全部源/fixture SHA，再以独立durable identity执行。直接路径限定HIA assembly→完整Core验证→直接x86-64 machine emitter→ELF object→外部linker；gcc只链接object，不生成C或LLVM计算代码。

资源为1个CPU affinity、CPUQuota25%（不超过1CPU）、MemoryMax及RLIMIT_AS各512MiB、nice19；科学wall≤60秒，外层timeout90秒。源码与资源检查、Core正负probe、构建、全部native/VM资格计入同一次报告；编译最多20秒。使用已有工具链，不下载、不安装依赖、不换profile。若现有HIA环境选择器存在则拒绝，不通过清除选择器改变执行路径。

本协议冻结时尚无本组件native结果。后续通过也只关闭所声明的隔离字段预检/字节写入/原字节恢复原语，不关闭完整WSP owner、质量控制、生产事务或installed路径。
