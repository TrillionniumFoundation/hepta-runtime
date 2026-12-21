# 原生 owner 实际执行收据：独立读回审查

日期：2026-12-20（America/New_York）。本文补充原静态审查，不覆盖或改写原报告。审查过程中没有重新运行编译、测试、模型或权重事务。

## 结论

**原 owner 完整成员评估投影的指定真实归档测试已实际执行并通过。**

独立读取了结果、构建、源码范围和脱敏测试日志四份文件，并查询了原执行任务的权威终态。文件身份、源码身份、结果之间的绑定及终态一致。

这一结果闭合“新增完整成员投影能否通过原 owner 的实际只读路径读取固定历史归档”的执行门槛。它不等于生产部署、完整 BehaviorContext、HIA 全链执行或模型质量提升。

## 1. 独立读取的证据

| 文件 | 字节数 | SHA256 |
| --- | ---: | --- |
| RESULT_ATTEMPT_4.json | 1,467 | 932b03635ec6c9bb4946c8989325a4c53c6c5d98ae183def98360fa58e33ac41 |
| BUILD_ATTEMPT_4.json | 1,445 | 9d15dcb9262f4150d03986cbb58a01226ab792daea6f50395ad06ce7a3284b28 |
| SOURCE_CLOSURE_ATTEMPT_4.json | 4,046 | c0da26c93b86a4af9055ddd05fe129e5539ff1c4df665a511debf9ebcd6c1272 |
| TEST_OUTPUT.txt，脱敏日志 | 877 | 9a8e6612b9690901ab6f5b459cf978233284c865b44ae647d7cf4e4d12fea5fa |

BUILD 中的 target_test_receipt_sha256 与实际 RESULT 文件哈希精确相等。结果为 passed=true，构建为 exit_code=0、qualified=true。

执行任务 `1a296a22aa6-d253-208f` 的权威查询返回：

- state=succeeded，exit_code=0。
- terminal_publication_confirmed=true。
- cancelled=false，timed_out=false。
- 日志完整且持久化，没有截断。

这些是已结束任务的只读查询，不是审查者重跑测试。

## 2. 测试实际覆盖

脱敏日志实际显示：

~~~text
running 1 test
test mcp::weight_artifact::cohort::evaluation::tests::actual_archived_owner_complete_projection_readback_ef9a ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2854 filtered out; finished in 0.02s
~~~

本次只执行了一个显式选定的归档集成测试。其余2,854项被编译入该测试目标后由筛选器排除，没有运行，不能报告为2,855项测试全部通过。

该单项集成测试内包含两个真实历史 artifact 的正例核验，每份两个成员、49个编辑元素，以及四个内存 metadata 不一致检查。四个内存检查不是另外四个独立测试进程；两个artifact也不是两次新模型实验。

结果收据明确记录：

- 原 read_cohort 及原 v1 evaluation_subject 路径实际执行。
- 新 complete_subject 共调用两次。
- 实际 retained header/descriptor 核验通过。
- 以 output=None 执行原逆向流式核验，确认源、目标和恢复关系。
- 原五项 identity 及原v1 wire schema保持。
- 原证据、模型/manifest及隔离副本的字节保持。
- 历史 journal 链接核对完成，没有创建新 owner journal。
- 未重新打开历史原 source 路径。

## 3. 通过测试的源码与静态审阅一致

基线仍为 `b87cddaffb3afe1d7c9d854a77f9d74af7e6a0d8`。

| 组件 | SHA256 |
| --- | --- |
| 新完整投影模块 | cc58844debb9a613aafa21c3bdf282e5d23ff7bbe75663fdfb7a5b6b1629f206 |
| cohort模块声明改动 | 6711d1caeeb9bae5ea136b2bbe1fd358a981924c7797915078bdb091edc43673 |
| 最终显式ignore测试 | fc9bbaacb666dad6696e3bff698bf0d5d1dda06b70119f10e4441dea8f150f9f |

三者与独立静态审阅版本完全一致。构建收据还声明 qualified_source_files_unchanged=true。

SOURCE_CLOSURE 收据枚举13个关键源码及Cargo文件，其中包括新增模块、原descriptor/parser/tensor/artifact读取组件及Cargo.lock。它定义所列组件的身份范围；不能将这13项本身称为全部可执行文件、全部传递依赖或完整生产环境身份。

原历史模型/请求的五项 identity 没有改写为当前编译源码身份。历史在途 journal 的重放没有测试。

## 4. 成功这一次的资源记录

构建使用 rustc 1.95.0、locked/offline、no-default-features、单构建任务、无调试信息和未优化测试配置。测试通过显式筛选和 --ignored 启用。

| 指标 | 记录 |
| --- | ---: |
| CPU限额 | 100%，1个CPU配额 |
| 内存上限 | 8 GiB |
| 时间上限 | 480秒 |
| 隔离目录磁盘上限 | 4 GiB |
| 本次墙钟时间 | 80.2466秒 |
| 子进程CPU时间 | 79.5143秒 |
| 子进程峰值RSS | 4,932,996 KiB，约4.7045 GiB |
| 观测峰值隔离目录大小 | 1,111,768,789字节，约1.0354 GiB |
| 测试日志中的单项执行时间 | 0.02秒 |

CPU和内存限制已从实际cgroup读回。80.2466秒仅是成功的第4次尝试耗时，不含此前构建尝试、依赖准备或审查耗时；不能用于声称整个工作只消耗这一时间。

日志包含一条未使用方法的编译警告，没有编译错误。其他测试没有因这次成功而获得执行验证。

## 5. 成功结果仍不覆盖的事项

结果收据将以下状态保留为false或零：

- 预算norm算法重新资格验证：false。
- 生产隔离descriptor worker执行：false；本次走原生parser的测试路径。
- 历史journal完整request digest重算：false。
- scope准入、质量准入、生产准入：false。
- runtime全局配置使用、线上服务启动：false。
- 新HIA执行、模型前向、训练、patch、restore调用：均为0。

因此，可发布的准确结论为：

> 固定源码上的原 owner 只读归档路径已经实际执行并取得完整成员投影；两个历史artifact、完整成员与索引、逆向源文件身份均通过指定测试，原五项身份和原v1接口保持。该测试没有执行新的模型推理、训练、权重事务或生产服务。

原静态审查中的兼容性、预算、身份范围及生产集成边界继续适用。
