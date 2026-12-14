# ABI、条件安全命题与科学目标范围

状态机源码尚未编译或执行。下面是对源码控制流和数据布局的手工论证，不是编译器形式化证明，也不是本控制器资格结果。

## 1. 固定 borrowed-buffer ABI

入口为 `entry(state:readbuf, event:readbuf, output:mutbuf) -> u32`。三块缓冲区必须有效、初始化且相互不重叠；外层 ABI 对 extent/alias 的检查由已固定编译器提供，新控制器仍需后续实际验证。成功返回 800；所有 source 层拒绝码均大于等于 0xfffffff8。

| 缓冲区 | 字节 | 字段 |
| --- | ---: | --- |
| state | 800 | 8 个 u64 header；17 个固定身份；6 个回执摘要 |
| event | 768 | 8 个 u64 header；17 个身份；前回执、新回执、观察 artifact/canonical/payload |
| output | 800 | 下一状态，完整预检后才写 |

state header 顺序为 magic、version、phase、sequence、passed mask、最近整体 failure outcome、scope、failed-gate code。failed-gate code 的低三位为失败门 1/2/4；bit 4 表示 ERROR，否则为 FAIL；零表示尚无失败门。只接收 0、1、2、4、17、18、20。它与整体 failure 分开，所以逆向失败不会改写此前科学 FAIL 为 ERROR。

event header 为 magic、version、operation、expected phase、expected sequence、outcome、gate、scope。scope 只能是离线冻结有限证据域 1；没有 production/global-optimum scope。

从 byte 64 开始，每项 32 字节的身份依次为 transaction、protocol、goal recipe、data manifest、model schema、allowed support、parent artifact/canonical/payload、candidate artifact/canonical/payload、plan、forward patch、inverse patch、verifier manifest、owner context。

state 608/640/672/704/736/768 分别为最近回执、artifact 门、forward 门、objective 门、rollback 回执、edit 回执。event 608 为前回执、640 为当前回执、672/704/736 为实际观察的三个摘要。

INSPECT 要求全零初始 state；只允许候选/plan/forward/inverse 六项身份为零。PLAN 填入这六项非零身份，其余保持原样。此后所有 17 项逐字不变。所有 nonempty state 均检查状态字段、顺序前提、门回执 presence 与 mask 一致性。sequence 为 u64；MAX 值时拒绝前进，禁止整数回卷。

## 2. 阶段表

| operation | 前态 | 后态/约束 |
| --- | --- | --- |
| INSPECT | 全零 EMPTY | INSPECTED；实际观察父本三个身份 |
| PLAN | INSPECTED | PLANNED；固定六项候选/程序身份 |
| BEGIN_EDIT | PLANNED | EDIT_PENDING |
| EDIT_RESULT PASS | EDIT_PENDING | STAGED；实际观察候选三身份，保存 edit 回执 |
| EDIT_RESULT FAIL/ERROR | EDIT_PENDING | ROLLBACK_REQUIRED |
| BEGIN_VERIFY | STAGED | VERIFYING |
| VERIFY_GATE PASS | VERIFYING | 顺序 1→2→4；mask 0→1→3→7，最后进入 VERIFIED |
| VERIFY_GATE FAIL/ERROR | VERIFYING | 保存门失败和已有 PASS；进入 ROLLBACK_REQUIRED |
| ACCEPT_LOCAL | VERIFIED 且 mask=7 | ACCEPTED_LOCAL；仍需观察同一候选身份 |
| BEGIN_ROLLBACK | EDIT_PENDING 至 ROLLBACK_REQUIRED | ROLLING_BACK |
| ROLLBACK_RESULT PASS | ROLLING_BACK | ROLLED_BACK；实际观察父本三身份 |
| ROLLBACK_RESULT FAIL/ERROR | ROLLING_BACK | QUARANTINED |
| ABORT FAIL/ERROR | EDIT_PENDING 至 ACCEPTED_LOCAL | ROLLBACK_REQUIRED；可绑定当前尚未验证的门 |
| QUARANTINE FAIL/ERROR | EDIT_PENDING 至 ROLLING_BACK | QUARANTINED |
| CANCEL | INSPECTED/PLANNED | CANCELLED |

ROLLED_BACK、QUARANTINED、CANCELLED 没有继续编辑/接受边。ACCEPTED_LOCAL 可以显式回滚，但没有重新验证、替换候选或自动再次编辑的边。

## 3. 无部分状态写入

`entry` 中所有拒绝返回均先于第一个 `copy_range(output,...)`。预检读取 extent 已精确固定的 800/768 字节；所有读取偏移均为 8 的倍数且在各自边界内。循环上限分别为固定 header/binding/gate 数，不依赖模型维度。通过所有检查后，复制原 state、更新 header、必要时复制 17 项绑定及当前回执，所有输出范围均在 0..799。

因此在有效、稳定且互不重叠的输入缓冲区前提下，source 层拒绝保持 output 原字节，成功修改仅涉及 output。这个源级结论仍需固定编译器的实际 image 资格；它不等于对任意未知指针的内存安全承诺。

## 4. 条件接纳命题

前提：

1. 唯一可信所有者维护真实线性的 state 链，不允许回滚到旧 state 或伪造起点。
2. 文件 SHA、模型 schema、payload 映射、完整 artifact 读回和 owner 回执真实；受信 verifier 的实现及执行来源正确。
3. 所有注册目标、支持集、law/world/state/profile 和 verifier 身份在候选结果选择之前冻结；回放旧结果时引用旧实验原注册合同。
4. 实际执行遵守 source、编译器、image 和 ABI 合同。

则对任意到达 ACCEPTED_LOCAL 的链：

- 唯一父本、候选、目标、数据、程序和 owner 身份自各自冻结点后不变；
- 存在一次成功 EDIT_RESULT，实际观察候选三身份；
- 依序存在三次同候选、同目标、同数据的 PASS 回执；
- 期间没有 FAIL/ERROR 门，因为这些边进入没有 ACCEPT_LOCAL 出边的恢复分支；
- 不存在仅凭一份缺失/未知结果或一个 metric 字段直接接受的合法调用路径。

证明对 transition 次数归纳即可。唯一 ACCEPT_LOCAL 前驱要求 VERIFIED 且 mask=7；唯一进入 VERIFIED 的分支为第三门成功；唯一 mask 序列是 0→1→3→7。每次边都比较所有绑定及 expected phase/sequence/previous receipt。失败边之后只能恢复/隔离终止，不能回到 VERIFIED。

这些是**带外部真实性前提的控制流结论**。4×u64 equality 不验证 SHA 原像、签名、证据内容、模型行为或注册时间。该 HIA 源不能给恶意伪造 state/event 的 caller 授权，也不提供跨进程 durable replay prevention。

## 5. 回滚命题与整 gzip

计划的每个记录为 `(i, old_i, new_i)`，下标严格递增，old/new 均为有限 binary64 词。前向原生补丁只在 parent[i]=old_i 时写 new_i；逆向记录为 `(i,new_i,old_i)`。在前向输出未被外部改变且 WSP18 已有合同成立时，逆向输出逐字等于全部 196 词父本，包括未编辑词和 signed zero。

这个命题只覆盖原生 payload。`fit53_adapter.rebuild` 另检查完整 canonical 模型与父本相等。gzip 精确字节不由这两个结论推出。为得到第三层结果，host 在 inspect 时保存完整原 artifact 字节；回滚从该存档逐字复制至独立返回文件、fsync、整文件读回并比较 SHA 和 bytes。只有三层均通过，才发 ROLLBACK_RESULT PASS。原候选保留，没有把新压缩文件假称为原 gzip。

程序退出、机器重启、传输未知或持久 journal 缺失不满足自动恢复前提。当前实现不宣称 crash atomic；未知副作用需要独立只读协调，不能复投原编辑请求。

## 6. 有限图目标能推出什么

对于固定有限状态集合 S、固定 point laws L、同一策略定义和精确归一化 transition/terminal/fee 语义，若验收已证明

`V_candidate^ell(s) >= V_parent^ell(s)` 对所有 `ell in L, s in S`，

则对任意冻结 law 上的非负初始联合权重 `mu(ell,s)`，加性期望总目标不降低，因为差额是非负 delta 的非负线性组合。若初始分布允许的每个 law 上均逐态非退化，则这些 law 的最坏初始期望也不降低。

这不是一般 NDU 保持定理。它不扩展到未覆盖 law、状态、市场分布、连续尾部或非线性效用；也不授权用 rectangular 逐态 adversary 代替固定未知 law。仅根节点收益变好无法推出全态不退化。已有 root law-coupling 反例保留其原实验身份，不在本目录重新执行或计为新结果。

HIA Q32 内核只计算固定 numeric path；其每步 rounding 误差界不能证明上述所有状态策略价值，更不能证明一般 BSDE NDU、现实收益或最优编辑。

## 7. 本轮没有做的事

没有执行 controller 编译、native transition、原生 patch、模型前向、参数写入、优化器或新的 toy。上述符号论证及语法检查属于源码准备；真实 checkpoint 接线仍须绑定已完成证据及独立 owner，之后再由根代理确定唯一必要实测。
