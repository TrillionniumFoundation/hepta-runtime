# HCSN 七组16臂：独立静态审阅

结论：在已声明范围内未发现阻塞。审阅对象为原样恢复的 revision2，协议 SHA 3b2bb5c95ef3d2ec623cb736d0ba1b565f000e8841cdd3d4859784e6b8f8fedb。这是源与合同审阅，尚未编译或执行模型。

## 数学与操作口径

七个区间完整覆盖166参数，掩码准确实现2个基线、7个add-one与7个leave-one。先保存并decode/encode核验全部16模型，再做完整动力学forward；不是只计算读出。原两个基线与既有四臂对应输出的53820个F64词必须全等，另保留TorchF32容差及argmax门。

对高者更好指标，A_g=v({g})-v(empty)，L_g=v(all)-v(all except g)。L_g-A_g只识别包含g的高阶交互总和；16臂不等于128子集全因子设计，也不给唯一Shapley分摊。负CE使用方向正确。两端点分别训练、各组大小不同、dev已曝光，这些限制在方法中保留。

23920次forward，每次80步；原law_step一次接收全部8cell，因此1913600次law_step及15308800cell更新一致。5980是四对最终状态/输出的pair-row比较，不是5980个F64词，也不表示完整轨迹都被保存与比较。部分forward只报告上下界，终态未写出时实际计数未知。

## 执行与失败记录

源、原输入和工具身份在前后核对；旧四臂worker与owner绑定；release、固定事件身份、独立cgroup和资源门均存在。管道输出有固定限额并必须EOF，异常保留attempted/started/终态与前缀。最后源输入输出哈希和磁盘观察在owner CPU/wall验收之前。outer的systemd unit独立拥有且有自己的210秒上限；不能把h调用结束本身当作该unit已经终止的证据。

失败混合臂的准确率不会触发实验拒绝；原基线或数值资格失败则不授予任何混合臂质量资格。全部公开结论仍仅属于旧1495dev。没有读取或改动官方test名单。

## 两项非阻塞报告提示

1. METHOD承诺每类召回，当前RESULT保存混淆矩阵、label_counts与macro recall，没有显式逐类向量。最终报告可由这些保存计数直接列出逐类召回；无需模型重跑。
2. 协议legacy字段same_dynamics_word_checks的值5980已经用相邻unit说明为pair_rows。最终报告统一用pair-row，避免把它写为字数或轨迹数。

## 未覆盖的执行事实

此次不证明远端stage、完整工具链、实际cgroup或终态已成功。仍需原流程逐字核验并由root放行。本审阅执行0编译、0模型、0DP、0优化、0干预artifact生成、0官方test读取。五份源码和METHOD/protocol的完整SHA见伴随JSON。

