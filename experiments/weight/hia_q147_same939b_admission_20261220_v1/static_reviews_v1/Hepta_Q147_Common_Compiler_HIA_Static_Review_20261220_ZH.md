# Q147共同编译器：HIA侧独立静态审阅

对象：compile_same_q147_rows.py，21816 B / f759e0da48ca4be87b0f9429098bb13136e5ed8c50e68ccd5dee8a7e1edc3488。

结论：所读源码与实际JSON结构范围内无阻止一次受审、有限共同编译的实现问题。这是静态审阅，不是执行授权；尚未证明真实重建C的SHA或全矩阵unit门已经通过。科学模块import、矩阵编译、solver、native、model、argmax、DP均为0。

全文对照已读原quantization_robust_lp、fixed_belief_linf_lp、fresh_constraints、compiler、freeze_lp_rounded_Q、load_saved_inputs与execute_once。补读原rigorous_tanh.py确认CURVATURE=1/10，encode/decode正是有理数字符串映射。固定B对终端RHS的贡献保持原式。

标准库JSON/gzip结构读取确认：原interval的9字段均为字符串；16个extra comparison全部含group；compact_inputs_v2的新fixed-target五组requirements与4448个witness字段匹配源码。首次在v1目录查新target未找到，随后只读定位至v2；未执行或重建任何数据。

## 关键核对

- 原三个NPZ完整npy成员按独立binding核对。新Aold前19943行必须匹配原C前147列的独立SHA和字节数，另16行核原parent坐标变换RHS；没有用重建A自己证明原来源。
- old qrow复现+0数组的+=H/-=H，零canonical为+0；fresh qrow复现sign*H，保留/翻转±0。w/u不同，两个Q动作使用不同49块，非零只作精确符号变换。
- 每个旧H组完整计算d=H·(B_R3−B_reference)，检查RHO±d；mid=t_mid+g_mid·d，error=eps0+RHO·eps1+(1/10)d²。beta终端贡献、原E与2^-36 guard均保留。

- 原parent/reference/B范数、半径4、128位向内halfside双侧平方条件保留；147坐标原binade、RN32 reserve、shrunken endpoints与有向F64 bounds相同。相邻F64检查确保最近的有向包围。
- 旧11094常量保留原guard；新6022常量保留原strict/non-strict tie，guard=E=0，合法零tie不被额外guard拒绝。16404 trust与固定B范数完整计数。
- 新witness读取首次保存记录：核H49/mask alias key、7140成员完整分区、五个fixed target/path requirement与全部比较顺序。不执行choose_witness、sigmoid、Actor或argmax。RHS=margin−constant+E+guard，有向F64值要求与原保存字段完全相同。
- A顺序old8865→new4300，rhs与origin/原row_id/group/w/u同步；最终13165×147全finite、|A|≤1且逐行含精确±1，无重新缩放。q0来自原R3 Q147，lower/upper保留原内盒。

## 执行与报告边界

该函数尚未实际调用。原C SHA匹配、全部真实H/行的unit条件、完整有理常量/trust门的通过，必须来自未来唯一受审运行及完整终态；不能把这里的静审改写为实际元数据准入完成。完整input/source pin、CPU/wall/output与unknown不可重试由外层封套承担。

报告saved_RN_bound_values_recomputed=False宜解释为“旧/新逐行E reserve没有重算或重新选择”。147坐标仍执行原公式及有向端点核验，不能称量化域部分0算术；已有saved_domain_coordinate_checks应保留。此为措辞限定，不要求改科学公式或追加实验。

原294条L∞ epigraph不能删t列后作为147维行。原生新L2 proposer将添加294条原box界；这与原L∞目标不同。原939b质量报告不证明新的L2轨迹通过；旧LP微负tightened residual也不构成exact内域非空证明。

## 审阅记录

源码全文：工具fb581a。原tanh常数/编码：e10b8a。实际旧JSON结构：158ab7。实际v2 target/witness结构：a8dc73。v1目录缺新target的只读定位失败：7b6134，未触发科学工作。

源路径：/workspace/scratch/601614ff46a5/research_resume21/q147_matched_adam_design_v1/compile_same_q147_rows.py。
实际输入来自 /tmp/wsp601614-q147-matched-recovery-20261220-v1/compact_inputs_v1 与 v2；后续应使用包含独立NEW_FIXED_TARGET的完整v2清单。

