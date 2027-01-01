# Continuation posterior shadow v2：三次失败与独立数值审查的复合来源

本版本只更改保存面板的来源准入。原九个 shadow 文件在 original/ 保持原字；前一版19文件冻结与阻断记录也完整保留。没有覆盖、monkeypatch 或伪造旧 validate_original_chain 的成功前提，没有把任何失败物理进程写成 completed。

## 原科学规则不变

原 PROTOCOL_ZH.md（SHA 4f1a684d8ad9f3f9d025f7642a47bafb8f5dc7852e6843e4c7a0cfc76611e73f）及 RULE_FREEZE.json（SHA 27bca2c225b7c0882e46bbd4164eff0b57a3149e0d16601e0e29bf477ef80cdf）继续约束候选、12门、读出与NDU规则。两个固定2×48 F32候选、每表示384字节、同一真实target的parent/staged/restored三代、F32提升F64后两个行dot及相减顺序、Fraction包络、law构造、Q16范围/误差/全packed-word核验保持不变。

完成时仍计划9216个缓存head、18432个F64行dot、4次field96 native和14次Q16 native。Core推进、生成样本、LP、梯度、拟合或候选选择、重新编译和VM fallback均为0。计划不替代真实attempt/returned/qualified计数。新的高hazard表示诊断使用另一字段和单独账目，不得替换本shadow两个固定候选。

## 实际失败链及成功范围

原240秒main失败：原ZIP SHA 1e0289ae3fcc37076d7d4f05619d53d0809fc1af777e9279f7aada00f9b806ba；status=failed、main_timed_out=true、counts_finalized=false，main_exit_code键缺省。旧外层原字未恢复，历史摘要不冒充已复验收据。

continuation-v2真实完成缺失64行与cold，checker在59秒超时，保存前1024行检查点，真实外部exit1。完整1536行RESULTS是明确类型的唯一面板逻辑投影，不是物理成功回执。1472行prefix逐字节保留，SHA a8295272853f7eb65e5e97c36f4485f9e4d6a09279ccd8c0321a2da7bcbc2cfd。

numeric-completion-v3在41.5秒叶子限额再次超时，真实外部exit1。它保存前1024行q证书及g4的256行机械/统计完成点，未闭合g5和全局数值条件。原360秒方案永久CLOSED_FAILED，已用科学时间约357.518680201秒，没有用名义剩余时间重试。

saved-numeric-audit-v4是单独授权、独立120秒预算的保存数据审查。它复用前1280行机械检查和前1024行q证书，补g4的q误差及g5完整原规则，保留三份失败记录。实际完成报告类型为hepta.saved-data-numeric-audit.bd7197.v4，不是旧checker成功记录。

v4采用经独立等价证明的固定字段dyadic证书核，只改变离线核验算术的表示，精确score/weights/bound及阈值不变。该缓存系数核不能替代本shadow实际target的原双行F64 dot。

## 来源准入

loader先核独立源码审查和composite admission的唯一role/path/bytes/SHA清单，再亲自读取并核每项字节。最外层v4证据包逐层绑定原失败ZIP、v2/v3失败包、来源冻结、owner/outer/intent/阶段终态、128份pair证书、完整面板、cold、累计账和独立审查。任何缺失、身份不一致、数值不完整或未reap叶子均在head/native前拒绝。

角色fresh_check在本版本只指原字v4 NUMERIC_COMPLETION；其schema及original_source_freeze_sha256必须显式核验。它不代表原verify.py进程成功，不被改写成旧completed记录。旧common中只接受旧成功格式的数值函数不调用。固定字段/source/admission和全部原12门仍须核验。

逻辑唯一面板1536行/768对/252034 Core与实际累计Core区间[252230,252426]分账。v2/v3丢失的未落盘进度以区间计账；v4新增384整数参考、32768事件、393216假设更新、256生成器重放、4096固定字段dyadic读出和1次bootstrap，没有新模型状态。累计整数参考[2176,2688]不能冒称精确值。原360秒失败与新120秒成功分别报告。

## 执行、拒绝与恢复

先冻结新版源码，经root/HIA独立审查，再对实读且独审准入的输入生成SOURCE_INPUT_FREEZE。numeric/provenance/identity/accounting/shadow_execution均准入后，才唯一派发。质量门失败仍允许离线stage/read/NDU/restore，结果必须拒绝采用；平均law改善不能覆盖失败门。

复用已有精确SHA的field96和Q16 ELF，不编译。1CPU、单BLAS线程、NumPy2.3.5、小端Linux x86-64 LP64、512MiB AS；科学120秒、100秒停止新工作、余20秒恢复/封存，外部180秒，ZIP32MiB，没有自动科学重试。

已确认stage后，在同一target恢复原字parent，所有门通过也恢复。native结果未知或进程死亡不得伪报已回滚，保持unknown/failed。只有12门全过、来源/数值/实际target/恢复均过且两表示组合law均获Q16明确改善，才可标shadow_pass=true；仍只是事后离线资格，production始终0。本版本不宣称生产owner、CAS、持久journal、崩溃恢复或完整交易收益。
