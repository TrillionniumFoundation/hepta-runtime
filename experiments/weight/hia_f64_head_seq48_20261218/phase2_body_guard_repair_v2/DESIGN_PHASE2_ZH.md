# 已保存 BP4 的 71,433 状态：原生 Q head 与 argmax 组合资格

本阶段保持完整 BP4 checkpoint、161 世界和全部状态次序不变。它检验已实现的原生 Q head 是否在保存的 H49 上正确工作，并把真实输出直接交给已合格的原生 first-legal-argmax。它不提出或选择新模型，不调用 Actor、优化器、价值 DP 或随机数。

## 既有资格和不变的算术合同

使用已保全的两个 ELF：head SHA `a91b8a073120cb9f650c7bde48736e57bb7149586bd3ad3b68a88c9f4191c76d`；argmax SHA `d101fb3671fbdf609d25273d485c649a41e88a01b97887c79644e1fb83d4bd24`。本阶段不汇编、发射或链接，也不重跑已完成的 141 次浮点控制或 233 次 argmax 资格调用。

head 对前三个 Q 行分别从 +0 开始，按 k=0…47 执行 `RN64(widen32(w[k]) * H[k])` 和一次独立的 `RN64(acc + product)`，最后再执行一次独立的 bias 加法。H49 最后一列的 +1 只是保存格式；不将原 48 项点积加 bias 改写成49项机器点积。原实现使用 NumPy/OpenBLAS，本阶段的新合同不声称与其内部 reduction/FMA 运算树逐 bit 相同。

Q0、Q4、Q5 与 legal mask 直接取原 BP4 保存的原始字。每个世界只调用一次 head，再把它实际返回的 HFARGM01 字节直接送入一次 argmax，合计 161+161=322 次。原生 argmax 保留最小合法 index，正负零相等；不引入统一正 margin。

## 固定输入及准入顺序

唯一科学身份是原 matched161 `SCIENTIFIC_OUTPUT_MANIFEST.json`，SHA `08dfa55d7572556e87145fb3a93a826c857a2729eb6174f171f9b43a6f88c585`。索引 SHA `222ee7b69bc8b85405e2cc83799107bc816a109f7eb00e9cdf65ee0c601b4993`；BP4 checkpoint SHA `1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134`；全量动作 SHA `2fdea4188c14e79ffc9ed142061c34dc3d75a4005c1b008c03ec64982c9801f0`。

每个世界读取原 `inputs/worlds/{key}/WORLD.private.json.gz`、`output/candidate_04/replay/{key}.npz` 和 `output/migration/{key}.npz`。只解码 manifest 固定的保存数据，不从旧 reachable-repair、Q147 新候选或新 D/T 输出替代 BP4，也不重新提取 H。另逐 F32 word 比较 BP4 与原 migration 所用 robust checkpoint 的 w1、b1，证明保存 H 与本次 head 参数使用相同固定 body。H 不依赖第四 B 行；该行的原有差异只记录，Q0/Q4/Q5 仍逐字保留原 BP4 replay，不能把原 R 的 B 或终端值当作 BP4。

读取器拒绝符号链接、多硬链接、文件读取期间的 inode/size/mtime/ctime 变化、错误 SHA、重复 JSON 字段、异常 ZIP 成员、错误 NPY dtype/shape/order、非有限数据、空 mask 或不完整全局次序。每个 graph 的 canonical identity 必须等于原索引。世界数必须161，状态数必须71,433，最大世界必须1036行，仍受已合格 head 的2048行与1MiB ABI限制。

在第一次模型 kernel 的 CDLL 和任何模型 native 调用前，所有161组 head 输入、原 q/mask wire、保存动作及其 SHA 必须完整写入新私有证据目录。全部源与两个既有 ELF 同样先验证 SHA。最后再次核对运行源、ELF及原 master manifest。执行结果不允许增加新数据、跳过负例或通过重启选择不同结果。

## 两层独立整数核验

第一层使用阶段一的原样整数 IEEE oracle，对全部214,299个 Q 分数计算逐项 RNE 机器结果并要求64位 word完全一致。F32 参数 widening 是精确且状态无关的，因此参考程序每世界预先 widening147次；各状态的48次乘法、48次累加和独立 bias 加法仍全部执行，没有抽样或状态结果缓存。参考逻辑与原生 SSE2 指令实现不同。

第二层把49个实值项（48个乘积及bias×1）解码为带符号整数乘二的幂，精确构造

`s = Σ w[k]H[k] + b`，`S = Σ |w[k]H[k]| + |b|`。

记 `D=2^53−100`，对原保存分数 o 与本次原生分数 n，逐项以整数交叉乘法检查

`|o−s| D ≤ 100 S`；`|n−s| D ≤ 100 S`；`|n−o| D ≤ 200 S`。

这等于 old/new 各自的 γ100 S 及两者之差的2γ100 S。它对原 OpenBLAS 的实际保存结果直接检查，不将某个猜测的 BLAS 运算树当作成立的前提。S=0 时必须全部误差为零。最大误差/S以精确分子分母记录，没有浮点容差。

新合同的相对误差模型还需无上、下溢。F32权重均有限；|H|≤1，49×maxF32远低于F64最大值。输入预检进一步要求所有非零 H 的原始 dyadic power≥−873，联合 F32 的2^-149最细格点，使所有非零精确乘积及累加结果落在至少2^-1022格点上。该条件固定在执行之前；不满足即拒绝，不根据结果放宽。最后要求两个 native kernel 与整数 first-legal-argmax 一致，而且71,433个动作全部等于原保存 BP4 动作。

## 成本、失败和报告范围

单核。worker CPU soft=hard180秒，父 supervisor另设soft=hard10秒，总显式CPU上限190秒。父进程总wall240秒（包含自身源/ELF准备）；外层唯一 h job wall255秒。两个进程各AS512MiB、单文件16MiB；子进程在自身bootstrap内设限，`-I -S`、独立session、父死亡SIGKILL，不使用preexec_fn。

完整参考计算包括10,286,352次整数模拟乘法、10,500,651次整数模拟加法、23,667次常量F32 widening，以及10,500,651个精确实值项。原生head内部还执行自身的真实SSE2乘、加、widen。已有控制资格、失败记录和编译次数保持原样；本阶段新增编译数0、native数最多322、Actor/solver/valueDP/entropy/model edits均0。

每个世界原生输出和完整整数比较都保留。科学不一致可继续完成剩余固定世界并以负结果结束；接口、格式、资源、信号异常则终止并保全已返回输出和计数。任何负例或超时都不自动换预算、换源、换key重跑。只完成部分世界时，completed计数是已完成工作的下界，未返回的工作不会伪装为0或成功。

通过仅表示：既有 BP4 的 Q147×保存H49→Q1/Q2/Q3→argmax，在这71,433状态符合新算术合同、误差门与动作一致性。它没有实现第一层/激活/Belief/First-Passage/Reset/NDU全链，也不是模型质量改善、未见世界迁移或生产准入证明。

## 显式修订与保留的前次拒绝

首个 phase2 封套 a6a27d6d 在检查 body 与 B 同一时拒绝，原 RESULT SHA ff9cf6fee210d29197b495619ea863db7df580667aa4a2fbd7a3ec44a6ed78b7，native/Actor/优化/DP/编译均0。该前提过强：w1、b1完全相同，B的48个权重和1个bias已有原BP4训练差异。v2只纠正为body同一并报告B差异，不改任何输入、kernel、整数参考、gamma门、动作门、控制向量或预算；保留原失败成本并累计attempt=2。完整差分和amendment随新协议绑定。
