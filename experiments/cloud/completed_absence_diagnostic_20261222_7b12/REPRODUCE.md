# 资源诊断回归的重放

在包含本补丁的干净仓库副本中，先核对实验目录的 SOURCE_CLOSURE.json。原资格固定的代码位于 tools/cloud-compute/，不是另一套实现。

从仓库根目录分别运行：

~~~bash
cd tools/cloud-compute/colab
python3 -B -E -s -m unittest test_completed_absence test_cleanup_unstarted test_scoped_profiles -v
~~~

预期50项。另在仓库根目录开始：

~~~bash
cd tools/cloud-compute/router
python3 -B -E -s -m unittest test_completed_absence_router test_hepta_compute -v
~~~

预期47项。两组均使用临时合成账本、缓存和fake provider，不连接真实云账户或现场ledger。重复执行的时间属于新的本地重放，不能复用原资格回执充当新的运行证明。

run_qualification.py 支持 --source 与 --output：--source 指向按 SOURCE_CLOSURE.json 还原的隔离源码根，并在该根放置相同manifest；--output 必须是新的目录。它先验证全部源pin，再执行上述两组测试。ROG原始完整源包保存在 /home/qian-qi/hepta-completed-absence-7b12/，正式原次资格见 qualification_001/QUALIFICATION.json。

测试通过仅验证只读诊断与保守状态保留；它没有赋予任何生产release关闭能力。
