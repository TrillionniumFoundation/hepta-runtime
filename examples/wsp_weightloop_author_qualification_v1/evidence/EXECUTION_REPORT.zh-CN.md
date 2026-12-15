# WeightLoop 作者软件资格：实际一次执行与原始成果

## 结论与范围

原作者 commit cbd76b57e6ecfc0be0fda3c797146cb06e82f7be 的16核心测试及2 scientific测试全部实际通过，无skip/error/failure；原seed17合成演示实际通过。唯一child退出0、没有重跑；15个冻结源文件执行前后及成果恢复时均保持原SHA。

这证明当前固定源在本次环境上完成了作者软件/合成演示资格。没有执行原四个科学预测器、没有新的GPT调用、没有Hepta候选、NDU收益或新市场泛化结论。演示程序是supplied-rule路径，不是另一份official_functional.py。

## 实际环境与成本

Python3.12.16、NumPy2.3.5、SciPy1.17.0；无安装。单核affinity=[0]，6个线程环境变量均为1。实际RLIMIT_AS=536870912B，RLIMIT_CPU=60s；外层GNU timeout90s，child82s接收界未触发。108个已加载shared images的路径/大小/SHA均在DEPENDENCY_PROFILE中。上游package的__version__=0.1.0与pyproject=0.1.1差异原样记录，以commit和逐文件hash为身份。

外层wall1.608539237s，child rusage CPU1.494053s；child自身记录wall1.418858180s/CPU1.429751157s。前置代码取得/审阅、后续归档不在此区间；计数观察器开销在内。这不是端到端编辑加速比较。

| 工作量 | 18测试 | seed17演示 |
|---|---:|---:|
| numpy.linalg.solve实际调用 | 146 | 55 |
| editor ridge_step调用 | 145 | 55 |
| static_reference闭式solve | 1 | 0 |
| static_reference Adam步 | 80 | 0 |
| static目标函数观察调用 | 87 | 0 |
| static返回的目标函数调用 | 87 | 0 |
| QR调用 | 11 | 1 |
| 显式editor.predict调用 | 50 | 37 |
| 缓存ReLU有限差分评估，按原32方向代码计数 | 3072 | 1152 |

测试另有recorded fixed_rules的12次propose，packaged路径93次（含预期拒绝输入）。演示为36次CV proposal+1次全反馈refit，未超过冻结37/56范围。L-BFGS没有在本资格中执行；scientific测试的optimizer='lbfgs'那一项实际进入MSE analytic分支，不能计成L-BFGS测试。

## 演示实际结果

选中output_lambda0.1_radius1.0，修改128个读出参数。75个feedback、150个query；没有把query outcome传入choose_update。原生保存再加载的最大输出差为0。

- query MSE：0.00464080644959493 → 0.001958806046622593。
- query BU20：−2.9309776663353133e−16 → 0.8476527138439386。极小负baseline是保留的浮点结果，没有截断成0。
- 全部13条selection记录（no-op+12配方）原封存在report.json；未据结果增加搜索或更改seed。

重要限制：原演示把初始w设为全零。于是以原w构造的隐藏偏置方向响应恒为0；multilayer与对应output配方在本例有相同结果。这是源级推论且与原记录吻合，不是追加实验。该演示不能证明隐藏偏置修复有效，更不能证明深层电路理解。18测试另覆盖非零w及ReLU变化，但仍只是有限合成资格。

scientific测试保留两条原fit报告：同一坐标的一次解析解和80步Adam，实际存储dtype=float32。它们的微小目标差与耗时只用于此测试，不升级成科学任务优势。

## 成果与离线事件

16个原始文件合计158037B，包含原stdout/stderr、18项逐test记录、事件日志、完整依赖profile、三个原NPZ和原report。恢复只做标准库字节/SHA/CRC核对，0 NumPy导入、0数组解码、0新模型/求解。

原始成功退出后共享环境短暂离线，一次只读CreateProcess失败；未新增进程，未重跑资格。该中间pending回执以immutable blob6a6444a9d5cb908871b4903962accdd3781cc2ed保留，本次完整回收关闭其readback pending状态。

AUTHOR_SOFTWARE_EVIDENCE.zip为对16原件的封装，95954B，SHA256 ef75cd6a5e48d7990102311c12ea8ad5e7cceee3d4ed974f1e8aadd4cb2e8408；Git binary blob fd5f8399a8872433af923c996328538f9a7d3ebf。所有成员与原件逐字一致。UTF8-only fetch工具不能直接读取该binary blob；另存base64 transport blob b66402a81123e985d3ce954683b01f2b33283a22并全文回读，客户端解码SHA与原ZIP相等。没有把失败的binary fetch写成成功。

执行前source20件包：runtime blob b0a27ea1170ee3032ab735f4e70f099ec0c09822，79677B，SHA256 b5289d67337d25abb76c06ef2a99720f6103dbec5a6a82705862ec4906a5daaa。协议SHA c3effe5140d2adaf5b6895eefdf19bb09f03e07311feacd9cdc5482c9f8a88db。均在唯一执行前完成immutable创建与逐字读回；未更新任何ref。
