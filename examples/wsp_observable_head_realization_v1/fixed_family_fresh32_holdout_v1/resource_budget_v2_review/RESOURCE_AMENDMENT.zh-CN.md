# Fresh32 资源 v2：同一科学程序进入既有 600 秒 Colab 路由

## 结论与当前状态

原请求参数不能覆盖资源：run_once.py 将 request.limits 与 limits.RESOURCES[phase] 逐对象比较，materialize_request.py 直接从该表生成请求，owner.py 也从同一表读取等待与 reap 界。因此把 CLI timeout 改为600而保留原900/930/960/985+5，不会构成合法的既有实验执行方案。

本包是尚未执行的独立 source_v2。31个活跃文件中25个逐字保留，20个Python中只修改limits.py。候选、12标签/11模型、32世界、原生成器、192次choice、去重、全部五门、风险及统计计算均不改。旧v1源、旧18项Colab资格和所有旧实验原件保留。没有H、provider、AST、模块导入、资格、种子、世界、forward或DP调用，也没有Git ref更新。

## 唯一资源修订

| 项目 | v1 | v2 | 实际语义 |
|---|---:|---:|---|
| EVAL科学验收 | 930s | 480s | run_once.check原函数不变 |
| CPU软界 | 900s | 499s | 原setrlimit代码仍为(CPU,CPU+1) |
| CPU硬界 | 901s | 500s | 明确满足总CPU硬界≤500s |
| 子进程alarm | 960s | 510s | 给480s后原件收尾留窗口 |
| owner等待截止 | 985s | 540s | 从原owner开始计时，原代码不变 |
| kill后reap预算 | 5s | 5s | 原流程不变 |
| owner完成验收窗口 | 990s | 545s | 不宣称最后fsync有545s物理硬界 |
| managed timeout | 至少1080s | 600s | 符合实际Router的1..600硬门 |
| 单证据文件代码上限 | 64MiB | 32MiB | common.Evidence.raw原写前长度门，不抬provider FSIZE |
| 地址空间/预留磁盘 | 2GiB/2GiB | 相同 | 继承hard不足则拒绝 |
| 总科学证据上限 | 1.5GiB | 相同 | 回收分卷/总回收准入另需封存，不等于已上传 |

只有limits.py、PROTOCOL_FROZEN.json、MANAGED_PLAN_TEMPLATE.json、MANAGED_ROUTE.md、README.zh-CN.md以及派生SOURCE_SEAL.json改变。协议除resources外的全部对象逐字对应的JSON值相等。MINIMAL_LITERAL_CHANGES.json给精确替换文本；反向替换重建原5个正文文件的完整字节。source seal单独重新生成，30个成员逐个SHA重新核定。

32MiB是收紧的文件资源边界。若某科学证据序列化后超过该值，程序在原Evidence.raw写前门失败，不删除字段、不按性能选择性跳过、不换世界，也不把将来归档分卷当作允许单文件超过FSIZE。实际继承soft或hard小于32MiB时仍不提升，必须在执行前拒绝或由根节点另行明确冻结，不能运行中调整。

## 既有性能事实与限制

原六子集实际RESULTS为Runtime Git blob75521c7f008c09bcf45840012ff508f5bdbcb979，291979B，SHA256 dff0d5e7e226dea4d0da00d110a33c21b06931c54c87633994fcebff6bbacc17。其H身份在原协议已绑定H1a27af75942；本次只读既有公开结果，不执行任何旧计算。

原结果记录科学wall31.067819350981154秒、CPU28.741364300999997秒，105462次完整predict、384次value DP、384次risk DP、15066状态、140348个risk mixture项。执行环境是原ROG Python/NumPy/BLAS，原32图已存在；本次Colab则要生成新世界并重新计算A，不能当作同工作量或同平台benchmark。

把旧wall仅按predict上限704000/105462比例放大约207.39秒，只是粗略可行性估计，不能证明480秒一定足够。新risk运算硬上限88000000与旧实际140348相差很大，生成/序列化/压缩和新状态规模也可能主导时间。保留480秒一次性失败边界比假设成功更准确：任何time/cap/碰撞/错误都保留原种子及实际完成计数，不重抽、不换日程、不再用新key续算或放宽资源。

## 同seal阶段链不能省略

phase_links.previous逐字要求previous RESULT.source_seal等于当前seal。v1旧资格的65件原文只能证明v1当时的18项PASS，不能修改结果中的seal、OWNER.child_evidence_directory或目录绑定来准入v2。

v2 qualify.py仍3980B/SHA62c71cb05855b9b8a84b9616e9105405912de770c096b7fafa0606d7ef78eeee，18个纯合成断言及其原预算不变。新seal尚无实际资格。下一必要执行应为根节点审阅后单独授权的一次v2 QUALIFY；v1旧任务不重放。新资格完成后，FREEZE才能绑定其实际原路径与完整原字节。v1 managed FREEZE包d164fb90ed6a738f3f27c74e2c637db612b24874仍为未执行历史，不可直接用于v2。

## 取种子前资源与数值准入

FREEZE可以使用已根审的NumPy2.3.5 v3实际numerical_contract；stdlib FREEZE不导入NumPy，也不把旧v3 profile说成本次新租约重新实测。EVAL仍由原numeric_profile在generator之前及评价之后逐对象核同一contract。

根节点应在ENTROPY前封存真实managed600计划可接受及一次只读继承资源观察：CPU0可用，AS hard无限或至少2GiB，CPU hard无限或至少500秒，FSIZE有效界至少32MiB，目标分区可用至少2GiB。该观察只对该实际环境成立；跨租约不保证继承限制不变。EVAL自身仍必须在任何generator/RNG之前再fail-closed验证。一个FREEZE短任务即使声明managed600也只运行原25秒科学/35秒owner预算，不填充长运行。

现有FREEZE wrapper的自身AS1GiB/CPU60是短FREEZE包装预算，不能直接拿去包EVAL并把继承hard不足忽略。EVAL transport还须单独封存setup/owner/reap/原件分卷和完整回收，保持科学源不变。所有阶段未实际派发；本包不能当作任何租约、600秒任务或新资格的实际成功证明。
