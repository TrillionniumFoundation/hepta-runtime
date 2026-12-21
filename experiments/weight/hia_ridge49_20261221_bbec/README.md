# HIA49：固定 Q147 原生解析编辑核

**实际六组已完成：6/6 原生求解通过，两组完整 Q147 F32 参数均与冻结 NumPy ridge 端点逐字一致，差异字数0。** 原生方法源、HIA、协议保持预先冻结的字节，实际执行由root完成一次，本次整理没有重跑。

详见 [ACTUAL_SUMMARY_ZH.md](ACTUAL_SUMMARY_ZH.md)、[ACTUAL_SIX_RESULT.json](ACTUAL_SIX_RESULT.json) 与 [ACTUAL_PROCESS_RECEIPT.json](ACTUAL_PROCESS_RECEIPT.json)。这三个文件逐字保留root已发布的版本，commit `2220db03811aafed91d972db59f24e945cb0cea3`。

当前结果只建立原生六系统与两个完整147参数向量的实现/存储身份，没有读取audit/test、运行模型、重新训练或择优。上游完整模型guard与世界价值采用条件独立判定；参数相同不表示NDU收益或guard通过。

原准备阶段的完整方法、对称性/±0语义、内部helper前置条件、单一导出、固定缓冲区边界、26/26 synthetic资格和预定真实协议，原文保留于 [PREPARATION_README_FROZEN.md](PREPARATION_README_FROZEN.md)。其中“真实待执行”描述该历史准备时点，现由本页和actual记录更新。

本核只消费上游预先定义并冻结的精确数值对称M；不执行对称化，也不假设Torch full-batch有限精度梯度与canonical quadratic逐位相同。原33核、52文件compiler、research profile与gate均未改。`COST_LEDGER.json`区分完整外层成本和其中的数值比较/原生子区间，避免重复相加。

完整私有包另含全部源、compiler/retained qualifier依赖、synthetic及输入协议证据、六组真实输入闭包、完整before/after/expected页、ELF和外层launch/stdout/stderr/return记录。新机器需按依赖映射恢复隔离路径，不能把这里的固定research资格当作任意环境的生产兼容性承诺。
