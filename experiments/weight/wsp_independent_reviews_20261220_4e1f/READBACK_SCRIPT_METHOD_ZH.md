# 原读回脚本的方法与使用范围

`verify_saved_evidence.py` 是已实际完成审阅的12737字节标准库脚本，原字节 SHA 为 `0cdb66b3a248f8550173aadfade5c76d69ed9f38780b537a270f66e9f1185864`。公开副本未修改、未追加运行。

## 固定输入

在一个新的独立目录放置该脚本及三个已存在的输入：

1. `library/HeptaRuntime_Common_Interval_Native_Qualified_Full_Evidence_20261220_v1.zip`，802549字节，SHA `d7dc51ede0ca18a1731736b5e96c84719a5dae1027b00bab6318c5cc102c8d27`。这是已保全的授权 Library 归档。
2. `published_QUALIFICATION_RESULT.json`，复制自固定 commit `818af98c1c2d1bf4d707b254f991ddac20853739` 的 `experiments/weight/hia_terminal_common_interval_20261220_v1/qualified_native_v1/QUALIFICATION_RESULT.json`。
3. `published_OBSERVED_TOOL_TERMINAL.json`，复制自同一固定 commit、同一目录的 `OBSERVED_TOOL_TERMINAL.json`。

以 Python 3.12 运行 `python verify_saved_evidence.py` 仅做留存证据读回，在同目录 create-only 写出 `Hepta_Common_Interval_Independent_Readback_20261220_R3.json`。已经存在该输出时会拒绝覆盖。报告包含本次时点和本地归档路径，因此新报告自身 SHA 不应冒称旧报告 SHA。

## 检查与证据层级

脚本完整核验 ZIP SHA/成员范围/CRC与309个文件身份；绑定协议的15个 planner 源、52个 compiler 源及3个驱动；核对发布工具 exit0与归档 launcher、worker、真实ELF和原命令回执。

它核对24例顺序、全部64位返回值、留存的输入/canary断言，以及冻结的wire/projection身份。19个有效输出逐字节对照固定预期，仅归一化原先声明的搜索计数槽并核范围；5个拒绝输出检查保持原填充值。完整72份32字节 fenv快照用字节比较检验。

它不导入HIA编译器或参考数学实现，不生成fixture，不加载ELF，不调用kernel，不执行Actor、DP、optimizer或任何训练。原driver所记录的输入/canary未改断言仍是原执行观察；本脚本不将其冒称一次新实测。

公开脚本只是原证据的核验器；没有原固定归档就不能宣称完整核验成功。24个固定案例不等于全域形式证明，旧Safe Core的无环SMT也不覆盖此新循环程序。
