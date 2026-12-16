# F64 原件 → 原 owner → HIA VERIFY → inverse/ROLLBACK

## 结论

本包实现一个独立、未注册的研究事务入口。固定基线 Runtime **24cba573db2a3f51efeb622ba37647ce32ec0b66**。新增 Rust source/tests、单次 C-ABI worker、原件 materializer、create-only stage 与 operator CLI。已完成本地 **12/12 纯控制检查**和5个Python AST；**新25个Rust测试与4次native调用仍未执行**。旧34/66/104资格未重跑。没有H/provider/ref/主线注册修改。

真正缺口是：现有F32 publisher主动拒绝fit53 F64，原1024B门语义也不等于新模型质量。新模块使用真正的 `native::observe_terminal_output`，只有原host/key/digest的权威终态及完整输出能产生新观察对象；序列化JSON不能构造这种对象。

## 复用和新代码

| 部件 | 本次行为 |
|---|---|
| Runtime原生进程owner | 沿用正式start和opaque observation；不另造SSH调度 |
| 原native_domain_verify | 逐字语义复用完整1024B/2048B/24binding检查；独立副本去掉5个expect、换tabs并增加只读after getter |
| f64_artifact | 全gzip/canonical/196词三重身份；保护±0与超过2^53的JSON整数 |
| packet | full u64不缩窄；先保存完整stdout/stderr再判断；1024须继续核phase/verdict |
| owner/journal | create-only intent、fsync、共同flock；已有intent永远observe-only；候选全字节CAS后才inverse |
| rollback | VERIFIED或ROLLBACK_REQUIRED到RESTORED的有限参考，全部1024B比较，generation/epoch/revocation递增 |
| worker | 每个进程至多一次已资格native调用，distinct buffers，输入回读不变，原image逐SHA；无模型/数组/DP |

当前工具元数据仍表明：`h_weight_artifact_patch/restore`处理F32/F16/BF16 safetensors；`h_weight_linear_forward`是有限F32单层顺序累加；`rea_model_session_open`是owner-bound不可变快照。它们不能代替这里的F64 JSON.gz或完整Actor/双law风险证据。本次未调用这些H工具。

原[34资格](https://github.com/TrillionniumFoundation/hepta-runtime/tree/24cba573db2a3f51efeb622ba37647ce32ec0b66/examples/wsp_hia_domain_owner_v1/native_verify_semantics_v2)确实是crate测试，不是完整F64正向子进程测试。其原终态与源pins保存在SOURCE_REFERENCES中。

## 固定模型与四调用

原源码明确物理行是WAIT、READ、REPAIR、Belief，各48权重+1bias；逻辑六动作是STOP、WAIT、READ、REPAIR、SUBMIT0、SUBMIT1。48/97/146分别对应三个continue bias，不是仅凭49stride推断。本次只固定AXIS1的**97/READ**，147..195全部Belief词保护。父gzip162370B f08c9cf2…513edd；候选162368B cce00df9…17c0。整个canonical与196词逐一核验。

提案仅4次：patch→VERIFY→inverse→ROLLBACK。其中patch2次、domain gate2次；新controller/planner/model/DP/solver均0。每步有唯一稳定key；worker CPU5s/hard6、AS256MiB、alarm8s，Runtime timeout12s。原stdout/stderr各最多16KiB。全状态/全返回字保留，绝不以exit0或1024直接PASS。

VERIFY risk PASS、FAIL、UNRESOLVED都在**研究沙箱**inverse；只有真实inverse恢复全部父词/canonical/gzip，并观察新ROLLBACK完整终态后才写COMPLETE。风险PASS是phase4/verdict1；FAIL或UNRESOLVED是phase6/verdict2或3。没有ACCEPT生产操作。协议拒绝、未知、部分输出或持久化失败保持隔离，并不冒称自动恢复。

固定质量范围是 `AXIS1_RETAINED_ACTUAL_PLUS_NATIVE192`：质量来自已经完成的原Actor/risk/native192，当前四调用不新增质量证明。它以已认证历史scope2 EDITED帧为前缀，不重做INSPECT/PLAN/EDIT；计数是新研究namespace的历史消费计数，不能当生产generation/CNS水位。

Root后来提供的BP3 ordinal9是**不同候选**。当前materializer明确拒绝替换AXIS1字节；后续必须独立封其完整父/子、controller、实际质量与风险authority，不能继承AXIS1标签。

## 失败与恢复边界

已有intent（包括落盘后、尚未launch时崩溃）只观察原key。Root不能换key重派。每次恢复重新观察原opaque terminal，不信任保存的passed字段。inverse前复核私有candidate全payload/canonical/gzip与完整VERIFY generation。所有阶段原件均保留。

这提供保守at-most-once和正常链闭合，**不证明任意崩溃可自动回滚**。部分write/fsync文件造成精确冲突即隔离；未知gate或缺失输出不得自造状态。前提是私有稳定父路径、无外部删除替换和共同writer锁；flock/前后stat不单独排除外部ABA。研究恢复handle只在最后真实ROLLBACK后发出，且不能作为生产授权。

## R21差异

[R21 runner](https://github.com/TrillionniumFoundation/hepta-runtime/blob/14058d6576df5813d504d92233dab473f72903e9/examples/wsp21/agent_preview/runner.py)是17270B、blob d6904eef7e8973fa9d9f69107c94b7a71f8b217d。可复用其“agent proposal与可信validator分离、固定snapshot、正常路径restore”边界。private-CI报告da412631…§12的m1 F32 apply/restore与合成quality资格，不是fit53 F64、durable跨进程、任意effective parent完整质量闭合。此包复用正式Runtime owner，不复制它的不同F32模型路径。

## 待执行的精确顺序

1. 只在新隔离copy应用INSTALL_SPEC，旧34实际树不动。基线/旧模块pins全核。
2. 按AGENTS既有ssh dev运行Rust1.95 locked编译/格式/检查和新命名空间25测试。旧测试不冒充新资格；原失败log须保留。
3. Root绑定真实runner SHA、source closure、现有host policy的配置SHA与独立controller state目录。不得猜路径、覆盖默认配置或占用现役owner目录。
4. materialize.py读取固定34历史原件、root review和两gzip，输出完整PLAN和七文件REMOTE_PAYLOAD。Runtime在启动前重算真实request_digest；Python序列化错误会先拒绝。
5. 仅byte-stage后先执行preflight（0native），根审PLAN/闭包后才advance。PENDING只继续同PLAN/同keys观察。
6. 收齐4个原job终态、完整输出、真实恢复容器和COMPLETE，才能称本研究链实际完成。

新生产代码无不允许expect/unwrap；外置测试按仓约定使用。Rust fmt/check/clippy/双feature/release尚未运行，不能声称全项目gates完成。

