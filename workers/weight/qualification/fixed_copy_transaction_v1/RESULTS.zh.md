# 实际补丁—原生质量拒绝—精确回滚：完整 q2 资格

完整 q2 已真实通过。一个控制器在隔离私有副本上执行 stage 补丁，读取实际返回字节，交给正式 Runtime quality role；实际质量拒绝后才授权 inverse，再次评价并确认完整字节与输出恢复。这个结果闭合了固定候选域内的补丁与质量角色交接，不是一次模型收益改进。

## 1. 本次实际闭合的数据流

stage 与 inverse 各执行一次 owned patch_f32。控制器先核原 client 的可信终态、原生命周期 intent/done、官方 owner/acquisition/lease/artifact/generation 与完整输入输出，再经同一个固定 Rust MCP binary_read 取得36B补丁和9516B参数payload。参数payload分4096/4096/1324三页；每页固定版本、偏移、大小和SHA，最后核完整SHA。

原472B头与这次实际返回payload构成9988B adapter。官方store.put的入参就是这些实际字节，随后核完整get字节、canonical metadata与管理员候选ref一致。预登记模板只提供允许身份，没有被冒充为本次执行证据。精确去重前后ledger保持不变。

quality role用固定base/A缓存和当前候选B执行72行。控制器取得实际576B logits并独立核四门；保存的v2记录仅在整个logits向量及既有来源/profile依赖完全相同时复用，没有重新计算softmax。

stage的实际决定是REJECT：32个PRICE输入上的ACT2 logits字节门失败，另外三门通过。ACT40 raw为20/40，既有v2覆盖40/40，推荐诊断成本为1/2。这里的PRICE门不是PRICE预测头质量，成本也不是已实现的交易利润。

只有与实际stage handoff和候选身份绑定的EVALUATED/REJECT才生成固定inverse授权。UNKNOWN、NOT_EVALUATED、缺失证据或未确认调用都不能授权inverse。inverse消费本次stage的实际参数，恢复完整9988B，之后再次通过官方字节交接和72行质量评价。完整576B输出与原72行输出逐字一致，四门全过。

## 2. 重启、幂等与生命周期

本次实际重启两个Rust MCP controller，保持各自原worker、session和owner。重新打开原持久journal后，控制器核原inverse授权未变。已完成stage patch及quality各重放一次，返回原client/job/result；各自改内容同key被拒绝。这些操作新增owned调用为0。

成功终态包括6个不同变更client、2个原worker均可信succeeded0；2个owner closed，4个lease released，0active、0pending。legacy patch profile的quality/affine两个lease仅为未使用保留，不能计成质量证据；真正144行质量调用属于独立quality-only session。

这是两个session由一个控制器协调的补偿事务，不是跨两个SQLite库的ACID提交。实际重启测试未重启Python coordinator。持久intent为未知状态保留原身份，但本切片不宣称任意协调器崩溃后会自动完成恢复，也不会在finally盲目inverse。

## 3. q1失败保持不变

q1真实失败，原因是controller错误复用只处理cost的quality回复包装桥。固定transport会同时注入cost与session_id；quality内部结果已有session_id，而patch内部结果没有。stage patch在此之前已真实完成1次。q1未运行quality或inverse，两个原session随后确认关闭，0pending/active。

q2只接受已观察的真实合同：wire键恰为retained键加cost和session_id；session_id必须是原session字符串。移除这一已验证字段后，继续使用原四字段cost门及全部retained值的canonical相等门。不忽略未知字段。

独立静审另外发现Journal构造在flock后binding校验/首次写异常时的fd泄漏。q2将这些步骤纳入原有异常关闭fd的try保护，并验证错误binding失败后，正确binding仍能在同进程重新取得锁。该修改没有改变任何inverse授权或质量门。

原16合成测试及其旧core身份保留。新5项定向测试验证包装合同与构造清理；不把原16项改标为新core测试。完整q2是根审明确批准的新资格，以自己的新stage证明全流程；没有把q1前缀接成一次新的成功。

## 4. 实际调用与成本

| 尝试 | patch owned | quality owned | Core准入 | native总数（含准入） |
|---|---:|---:|---:|---:|
| q1失败 | 1 | 0 | 4 | 5 |
| q2成功 | 2 | 144 | 4 | 150 |
| 两次实际成本合计 | 3 | 144 | 8 | 155 |

q2共146次owned，两个编译准入另有4次native；q1+q2合计147次owned。原formal72没有重跑。新Torch/模型forward、训练、Python RN参考和v2 softmax均为0；原生B2内核实际执行的RN-F32运算仍计入native调用。

q2总wall为34.2160601192154s，其中初始化4.445515278959647s，finally清理0.028215184109285474s。coordinator CPU为2.74414482s，直接子进程CPU为2.863304s；后者不包含单独受监督worker，不能相加后冒充完整主机算力账。q1的13.902052963152528s另列，未抹去。准备、源码审查、5项测试和归档不属于本次run计时。没有训练加速比或普适性能结论。

实际coordinator/两个worker分别核其cgroup；已结束client核绑定job/nonce的原supervisor request。声明上限之和6.5GiB不含SSH和metadata等未单计开销。运行前MemAvailable为13949169664B，home可用23748956160B，通过原10GiB/2GiB前门。实际425份来源/输入after检查通过。

## 5. 模型与部署边界

候选是预定失败控制，唯一目的是验证拒绝和恢复。三profile固定B-cache只覆盖已保存的72行，没有新增holdout、任意B搜索、状态表示改进、完整原生encoder/base/A或native softmax。ACT2在PRICE输入上的字节保护不能替代PRICE预测模型的测试。

三生产模块仍是已发表d3d7256的原字节，Rust仍是73e12d8源绑定的旧固定binary；新增的是可复核的控制器资格源码与证据。此结果不表示live服务已部署该draft，也不授予生产模型激活或交易权限。

公共JSON保留精确源/协议/结果身份和计数，不公开B原字、features、logits、完整weights或私有路径。完整原始日志、工件、官方SQLite、返回buffer、请求、client/worker终态及两个尝试的源码都在私有档案中保全。
