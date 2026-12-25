# 已发布 generation 的完整恢复合同

本合同在任何本包资格执行之前冻结。范围是隔离合成参数的真实持久发布与
恢复，不授予此前真实 alpha probe 质量通过，也不修改生产模型。

## 恢复对象与单调代次

复用 `maxaffine_generation_v1` 的不可变参数 manifest、完整字节关系、物理
owner、typed expected-current 和单 SQLite 发布边界。原包不修改。

先通过原 synthetic promotion gate 正式发布非零候选为 generation 1。
之后出现一个独立且绑定完整上下文的失败证据，才进入恢复。恢复至已验证
父版本的内容时，分配新的 generation 2；绝不把 generation 计数倒拨
到 0，亦不复用已分配但未发布的编号。epoch 单调增加。

恢复 manifest 仍包含全部有序 tensor artifacts，声明精确逆向 word plan、
当前失败 manifest、目标父 manifest 与原 source/quality approval。所有
未改分片的完整身份必须相等。最多恢复 512 个端点 pair，超过范围拒绝。
固定 layout、control、代码、源模型与质量域不会在恢复时悄然改变。

## 合法来源和失败触发

初始 generation 在一次事务中登记完整源资格证据、manifest 与 publication。
普通已接受 generation 的资格来自原 promotion terminal record；通过恢复
生成的新 generation 保留原 verified target approval 的完整链。

目标必须是当前版本的祖先，并拥有有效、未撤销的完整 source/quality
approval。任何已被确认失败的 generation 都不能作为恢复目标；目标身份、
approval SHA 与 caller 预期必须一致。不会凭文件存在或旧 generation
编号猜测其资格。

触发证据必须绑定物理 owner、当前 generation/manifest、控制/数据/评价
代码、质量合同及失败类型。受信任的冻结 trigger validator 验证证据；
调用者不能自行填写一个裸 failure/accepted 标志。资格中的 validator 是
明确的 synthetic fixture 谓词，不代表真实 checkpoint 的质量判定。

## 持久状态与完成边界

1. 校验完整 expected-current、请求和目标身份；独占保留恢复请求并持久化
   trigger intent 后，才能派发 trigger validator。
2. 可信失败确认后，在原 owner 下持久 fence 当前 generation，停止其未来
   受本接口授权的执行。此前已派发调用不能被宣称未执行；保留其身份。
3. 读取并验证当前和目标的全部 tensor、祖先关系与 source/quality 链，构造
   完整逆向编辑关系。恢复期间换片、换 manifest、缺少来源或陈旧 head
   使恢复拒绝；已确认的失败 fence 保留。
4. 在一个 SQLite 事务中写入新 generation、继承目标资格的记录、完整
   publication 指针和恢复完成记录。回复丢失时只能重放该终态记录，不能
   产生第二个恢复 generation。
5. 未完成的 trigger 或恢复 intent 不会自动重试、释放或声明 absence。
   明确拒绝可成为终态；未知执行保留原 reservation 和证据。

这里的自动恢复发生在可信失败被确认之后，不需要再次人工确认。不存在
安全父版本或父工件损坏时，结果可以是已 fence 但未恢复；不能用伪造来源
或删除保留记录来制造成功。

## reader 与执行边界

旧 reader 保留原 generation 的不可变 audit view，不会读到混合分片。
新 reader 绑定新发布 generation。audit 读取本身不授权模型执行。

执行授权必须同时检查当前 publication、reader 身份与失败 fence。已失败
版本不能取得新执行 ticket；已派发旧 ticket 的结果不能在恢复后被当作
当前版本结果交付。已返回给外部调用者的裸字节不能被 SQLite 召回，因此
后续 Runtime adapter 必须经过此授权入口。没有生产交易副作用的逆转声明。

## 冻结资格矩阵

必须包含以下隔离场景，不能按结果删减：

- 已接受且发布的非零 generation 1，经可信失败恢复为 generation 2，完整
  tensor 与控制精确等于已验证 parent，计数单调；
- 旧父、旧失败和新 reader 的内容一致性，以及失败/陈旧 reader 执行拒绝；
- 当前/目标/质量/触发 identity、source approval、祖先关系、完整分片缺失
  或替换的拒绝；
- 两个并发恢复调用、正在运行 trigger 的排他性、请求 key 冲突；
- trigger 之后与 fence 之后的中断保留，未知请求不重试；
- publication 提交后丢回复，重开 owner 后的完成重放不增加 generation；
- 已确认失败时父 tensor 或来源损坏，保留 fence、不发布伪恢复；
- 不合法 trigger 明确拒绝，原正常 publication 保持可用；
- baseline 已无合格祖先时不假装恢复。

所有 source、validator、触发协议及资格代码在执行前记录 SHA；保留完整成本
和失败结果。没有真实模型、native、teacher DP、新世界或训练梯度预算。
