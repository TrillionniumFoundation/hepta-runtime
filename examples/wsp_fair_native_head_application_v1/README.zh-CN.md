# 公平 LP / PG 既有候选的 HIA 原生头参数应用

状态：源码与请求已冻结待 root 审阅及单独 GO；**尚未运行、未加载 .so、未构建任何原生产物**。本任务是对两份既有候选进行物理参数应用与精确逆向，不生成新权重候选，不改变任何已选模型，也不重复模型质量评估。

## 1. 四个唯一调用

顺序固定为：

1. A 的原始 196 词作为 base，以 LP 的既有目标词构造严格递增补丁，调用原 word_patch.so。
2. 以第1次**实际返回的 native 输出**为 base，调用同一 .so 和逆向程序，恢复 A。
3. 重新以原 A 的 196 词为 base，应用已冻结 PG 目标。
4. 以第3次实际输出为 base，调用逆向程序恢复 A。

最多四个 native entry call；不调用 transaction.so、Q32 path 或 branch-DAG。中途失败立即保留已完成和未知状态，不追加故障套件、不试第二次、不换程序、不重新编译。原始 A/LP/PG 文件全部只读；编辑只作用于独立分配的内存和新任务目录中的副本。

## 2. 物理排列和精确 packer

完整读取了原 fit53_adapter.py、patch_backend.py、word_patch ABI README、word_patch.pseudo 和原真实 checkpoint runner qualify_real.py。原装配器的 Snapshot、plan、rebuild 逐字作为 vendor 保留，SHA 见 SOURCE_SEAL/SOURCE_LINEAGE。

每行是 48 个 w2 权重，后接该行的 b2 bias，全部以 little-endian binary64 打包：

| 物理 head 行 | 权重 indices | bias index | 角色 |
| --- | --- | --- | --- |
| 0 | 0–47 | 48 | Q continuation |
| 1 | 49–96 | 97 | Q continuation |
| 2 | 98–145 | 146 | Q continuation |
| 3 | 147–194 | 195 | Belief |

因此 Q 许可集合恰为 0..146，B 恰为 147..195。每个完整 payload 是196×8=1568 B。不是“先192权重再4bias”的布局。

原 plan 只为实际不同的词生成记录：LP147条、PG98条；PG的其余49个Q词本来就与A相等。两臂仍核全部147个Q词及整个196词目标，不把“PG只写98条”误称漏写。每条记录为 <QQQ> 的 index、expected-old bits、replacement bits，不是浮点 delta 或 byte offset。LP单程3,528 B，PG单程2,352 B。

## 3. ABI与拒绝语义

入口固定 wsp18_patch_f0，原 image：

a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225

FFI 参数为三组 (ctypes.c_void_p, ctypes.c_uint64)，返回 ctypes.c_uint64。每次都用真实、存活、互不重叠的三个 ctypes allocations，完全复制原 wrapper 的 buffer 合同。只有完整 uint64 返回值等于1568才是成功，不掩去高位外部ABI错误。

HIA 在复制/写入前验证全部记录：extent、严格index顺序、index边界、expected-old exact bits及被修改旧/新值有限。无效输入应保持输出 sentinel；本任务不额外执行这些故障案例。如果实际拒绝，仍保留其状态、所有输入/输出，且必须检查输入未被修改与完整sentinel是否不变。

新 Python wrapper 只增加四调用预算、原始转录和失效记账，不在Python中执行参数写入算法；实际修改仍来自HIA返回的output bytes。原patch_backend.py作为完整读过的ABI依据，不伪称新的Python wrapper自身是HIA。

## 4. 三层身份与逆向保证

INPUT_PINS同时绑定三份原gzip的bytes/SHA和三份完整canonical JSON的bytes/SHA。运行时先读取并认证全部输入，再允许加载image；没有自适应候选选择。

原 plan 的 rebuild(A.canonical,target.payload)==target.canonical 门要求：从A的完整对象仅替换物理head后，必须与目标完整canonical逐字一致。49个B词另有bitwise equality。若任何元数据、schema或非head字段不同，程序在native load之前拒绝；不会为了匹配目标而复制其其他字段。已保留目标字节和源身份可由root据原字段诊断，不能擅自扩大可编辑支持集。

对一个通过门禁的补丁(i,old,new)，正向native输出在i为new，未列入的词等于A且本来等于目标。逆向(i,new,old)保持同样严格顺序，验证actual forward buffer里的new后恢复old。所有196词相等是实际逐词检查，不靠哈希等价替代。49个B词在正向和恢复的完整身份中受到保护。

每个成功正向输出都通过原rebuild从A完整canonical构造独立JSON，并要求等于原LP或PG canonical；逆向输出也重建并要求等于A canonical。此为既有候选的物理重放，不是新候选搜索。

原gzip原字节通过最终只读重新哈希/逐字比较保留。本程序**不重新压缩**；不会声称重编码gzip能获得原压缩字节。

## 5. 事前有限成本

- 1 CPU affinity；Python子进程RLIMIT_AS=128MiB、RLIMIT_CPU=5s。
- 科学结果必须在子进程6s内完成；SIGALRM=8s包括证据收尾；外层为原GNU timeout --signal=KILL 10s。
- 当前16MiB可用空间准入；单输出4MiB、合计8MiB cap。
- 正常路径3次Snapshot gzip/JSON解析、2次原plan重建、4次实际native payload重建，共9次模型JSON parse dispatch；0 neural forward。
- 原gzip读取返回6次（预检3+结尾原字节复核3）；两对补丁，四次native、两个完整逆向。
- 0 LP/QP/PG更新、0训练、0新DP、0新图/NPZ、0新候选、0新build、0 H/provider。
- 这是子进程address-space/CPU限制，不冒充已经设置cgroup或完成Runtime CI。

程序先fsync各INTENT，再进入FFI；返回后先保留实际buffers/status，才接受head/canonical检查。未知或异常后的内存快照仅标记UNRESOLVED，不视为正常返回。COMPLETE及其绑定的RESULTS都存在、两个arm和四个成功计数一致，才是本协议成功。只有RESULTS或exit0的摘要不足以覆盖文件身份链。

若preflight、写盘或时限失败，原结果/失败/已写文件均保留。输出mkdir为固定create-only attempt；没有自动续跑，也不会对未知输出发起推测性inverse。原父本本来就未改写。

## 6. AGENTS 与科学边界

已读取原Runtime AGENTS，SHA130934918e05fcd40153e8261bcdd567ac154f822cc1f58ac46544e119697e0a。其ssh dev要求针对Runtime源码构建、测试和clippy门。本任务不修改或编译Rust，也不调用Runtime源码CI；使用的是已归档、精确字节绑定的HIA ELF，在隔离Python harness中执行本来已被用户授权研究的物理参数操作。root已明确区分此操作与Rust门。

因此本协议不声明完成22个Rust测试或完整CI，RESULTS中固定为Runtime_Rust_tests=0、complete_Runtime_CI=NOT_RUN。若AGENTS内容或artifact/环境身份发生变化，按SHA预检拒绝，不通过解释或更换route绕过。

完整模型forward、NDU收益、安全动作、真实law、策略选择及生产采用不属于本协议验收。本协议的PASS只表示两份既有目标的HIA物理应用和逆向字节身份通过。

## 7. 环境与执行状态

准备时只对现有输入容器和既有canonical文件做原字节哈希，未解码模型权重或构造补丁。随后executor报告offline；没有因此调用H或另找计算平台，也没有把offline记为本协议科学失败。

源码/请求以immutable Git blob交付。执行前root需要恢复固定源、三个原输入及三个原native文件，核对已冻结平台profile与磁盘准入，审阅此完整源码并单独GO。REQUEST中的一次命令尚未派发；没有本地AST或新资格PASS主张。原13故障套件和Q32路径核均不调用。
