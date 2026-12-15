# PG3 真实拒绝候选的隔离 HIA 事务

## 完成什么

本包准备一次已知拒绝候选的真实原生事务。对象严格是 fit53 的 PG3 ordinal 4，物理头为 196 个 binary64 词，允许支撑仅 [48,97,146]，即三个 continuation-Q bias。A 的原始 gzip 保持只读。包尚未执行；不能把源码封存当成这次 12 个 native 调用已通过。

原 PG3 Stage B 作业为 rog/1a27ac80bb2-10ced-1e202。已读取权威 succeeded/exit0、output_complete、output_durable、terminal_publication_confirmed 原回执；原 OWNER_RESULT 绑定了固定请求并记录唯一子进程已回收。RESULTS 的 135178 字节 SHA256 为 92a483ee386560f69b01ebedc30696b4c0dc2c205c19640c3e751c06da0f3acd。原结果中 accepted_pool_ordinal=null，PG3=A；本事务不改这一结论。

原实际 B 做过 45198 次完整 Actor predict、128 次候选 value DP 和 128 次风险分布 DP。这里只读取其原始记录，不重跑。完整原物件集合共 224 件、11969143 字节：171 个 B 输出、原 MANIFEST/COMPLETE、5 个 owner/日志、原请求、34 件冻结科学源码、4 件 Actor 依赖与7件原训练选择链接。另顺序核对原 226 个输入角色的 186402025 字节。输入角色的原文件不复制进输出归档；逐文件完整 SHA/稳定读版本保留。B 输出和源链的所有原字节包装成 ZIP_STORED 私有归档，不重新压缩模型。

## 原生与主机的边界

1. HIA image 5f0530d42120251ff3a884b707240dbe0464204275a920abf911e5bf35877e2c，entry wsptxv1_f4，比较 17 个不透明身份绑定，控制 800 字节状态与 768 字节事件。它不计算 SHA，不解释模型质量，也不替主机认证科学证据。
2. 已资格 WSP18 image a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225，entry wsp18_patch_f0，实际处理 1568 字节物理头与72字节三条 old/new 补丁。逆编辑交换相同三条记录的 old/new。完整 checkpoint 格式由主机适配；原生输出必须逐字等于既定候选头，并重建整个候选 canonical 后，才允许使用已保留候选 gzip。
3. Python 标准库 EvidenceOwner 绑定完整旧执行链，核实际存储的分数/动作/Belief/representation 摘要，再做原根分布的精确 Fraction 比较。它不是自由填写 passed 字段的通用证书入口。原科学执行者及已审源仍是信任前提；哈希不是签名，封存输出不能重新证明一段未重跑的 BLAS 计算。

原实际资格已完成：real_checkpoint_qualification_v2 有43 controller+5 patch，含 B35 真拒绝后的10+2回滚；root原件审计104成员/96ledger行。local_adapter_v2 后来的真实13调用故障窗口有11 controller+2 patch，最终 ROLLED_BACK/RESTORED_WITHOUT_COMPLETE，675项独立原字节检查通过。其旧 COMPLETE 确实缺失；本包不把旧中间 ACCEPTED_LOCAL manifest 当作最终成功。两套旧资格、ABI边界 fixture 均不重跑。原冻结 SOURCE_PROTOCOL 里的早期 preparation stage 字符串也不覆盖后来的实际记录。

## 三门和精确拒绝规则

制品门要求：实际 native 输出等于固定 ordinal4 的1568字节头；整 canonical、整 gzip 与原实际 B 的身份相同；恰3词变化、其余193词和全部非头字段不变。原 A/B49均逐词保护。

完整前向门要求：原请求、root GO、权威 H 终态、owner/child、原 profile、源码闭包、所有226输入与171输出全部匹配。对15066状态，重新比较保留 A 的六个实际 F64分数词与旧 A记录；用原mask及严格大于保留first-index tie，检查 A和候选4 的已存动作；检查候选 STOP/两terminal/Belief/logit词仍等于A；representation的整体SHA和原逐态相等计数受源/原件绑定。没有生成 H、mass、bank 或新前向。

此外读取64组已存 value/risk 表，比较完整向量哈希和根值/根分布链接，代入60264个 A/候选已存 mean 与 fee/charge/eta/reward-roundoff 恒等式。这些是对既存量的逐项一致性核查，不是 Bellman 或风险分布 DP。

冻结目标门完全继承原 matched_contract.py 的五项：完整证据；等权64根 primary 严格增加；四组 primary 均值不降；四组先把16世界根分布等权混合、再取 lower5%CVaR不降；四组 ES0 不增。primary 仍是原 normalized fixed-law 的 stored reward−stored fee，风险仍是 terminal posterior Bernoulli±1或STOP0减全部terminal charges；两者不是同一个收益变量。当前源只重新聚合 A和ordinal4 的8个混合分布与128个既有 root scalars，不传播任何新分布。

当 iid/learned 与 iid/independent 的 CVaR下降时，目标门给 FAIL；HIA进入 ROLLBACK_REQUIRED，主机调用同一原生精确 inverse，然后全196词、完整canonical和原gzip字节都要恢复。目标意外 PASS 也只执行 inverse并报告本次拒绝路径验证失败，不调用 ACCEPT_LOCAL。验收期望已知负结论，只用于回滚路径工程测试；不是把后见信息添加到新的科学接纳规则。

## 精确调用与失败边界

正常序列恰为 INSPECT、PLAN、BEGIN_EDIT、EDIT_RESULT、BEGIN_VERIFY、VERIFY_GATE1、VERIFY_GATE2、VERIFY_GATE4(FAIL)、BEGIN_ROLLBACK、ROLLBACK_RESULT。每个FFI前先持久 reserve，返回后保存私有完整转录，累计上界硬限10 controller/2 patch。任何 pending或未知返回不自动重放。原父文件从无写入路径；未确定回滚不能报告已恢复。

owner只启动一个直接子进程。验证接纳点≤45秒，子进程CPU≤30秒/AS512MiB/60秒alarm；父进程等65秒，最多5秒kill/reap，80秒alarm，H外层90秒/1CPU/1GiB。文件fsync收尾不冒称45秒以内；COMPLETE独自不构成通过，还需 parent 对24行ledger、12个实际转录、10个完整800字节状态、两次1568字节输入输出以及完整父gzip作第二次字节审计，最终 owner reaped/exit0 与权威 H succeeded。

单个新任务根目录与 attempt 目录只创建、不删除；旧任务、profile、服务指针、cache generation、撤销水位和registry全不写。一次性门的结论依赖父路径稳定和无外部删除/替换，不宣称分布式CAS或崩溃原子事务。超时/IO故障保留上界、部分输出与原始错误，不凭成功字段猜补回滚。

## 不外推

此包不涉及 pocket4 的321M参数 ModernBERT模型；不把 fit53 JSON/F64恢复说成 BF16 safetensors全模型修复。它不证明新留出、真实未知law、实盘PnL、全局NDU最优或生产采用。待审源码也不等于正式 MCP owner 路由已经全 HIA 化。
