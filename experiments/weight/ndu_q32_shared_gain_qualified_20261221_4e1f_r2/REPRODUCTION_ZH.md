# 复核与输入布局

公开 HIA、人工 workload/oracle 与科学源码保留冻结字节。完整实际测量、原始工具回执和 private prelaunch 在已保存的私有包中。此交付没有自动执行复制后的源码。

计数复核脚本只读取既有原结果。令 R 为包含下列原字节文件的目录：MEASUREMENTS.private.json、R1_RESULT_ACCOUNTING.original.json、SAVED_ORACLE_CHECK.json、POSTCHECK_OWNER.json、EVALUATION_RECEIPT.private.json、BUILD_RECEIPT.private.json、PROGRAM_CORE.json、native.so、native.o。完整包的 completed/ 已包含这些同字节别名；postcheck/ 下同时保留原结果命名。运行 source_posthoc/summarize_completed_run.py R 会 create-only 生成 RESULT_ACCOUNTING.json；既有该文件时须选择另一个只读输入副本目录，不能覆盖原结果。它只重建计数，不运行 oracle/native/VM。

正式工具调用带有旧 context 的不可变引用，原绝对路径也属于当时机器身份；不能把复制 archive 当成可在任意机器立即重新执行的许可或资格。新执行须独立冻结安装版本、预算、输入和新 context。这里只交付原事件的证据，不提出任何追加执行。

R1失败记录和R2成功记录各自独立。原METHOD_R2_ZH.md、PREPARATION_SUMMARY.json的PREPARED为保留的执行前快照；当前终态以RESULT_PUBLIC.json和原saved-oracle结果为准。
