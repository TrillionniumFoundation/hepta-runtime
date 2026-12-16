# 固定 WeightCode SCAN 原程序审查

固定 Git297c24db4b63c09a78d3552ac5f90865eaf95c9a、HF4c27541829737b8a4c438634d12792043409706d。七份 HF 原文已全文审读并核 SHA。本包尚未运行模型/测试/优化；仅复跑已发表程序，不重演历史 Claude Opus5.5 搜索或新 LLM。

程序修改128维 jump embedding、128维输出行、1bias，共257/803975词；三个全delta张量共3079数，多数0。方法是donor三行均值和0.9×旧语法margin floor，没有ridge/梯度/求解器。下载forward为FP64计算、FP32输出，逐字匹配官方模板59/17/7/4heads/CHUNK512。

静态成功路径完整成本：经验2call/65rows/2chunks；程序10call/15195rows/31chunks；最终test8call/7136rows/16chunks；总20call/22396rows/49chunks。程序枚举全部13203旧语法输入，包含旧测试输入；不读其隐藏标签，只读给定64旧经验标签。964新组合及964替换参考主要用于打印诊断。2568新+1000旧是已曝光历史划分，绝不叫新holdout或零数据/零forward。

仅donor赢家位置的floor可提供理想条件保留，不证明其他赢家安全：donor logits全0、END=.5而别处floor1，则新jump=.9可翻转END。此手算反例不声称原checkpoint出现。实际旧accuracy相等仍需分别报告fixed/broken，不能推出逐例预测相同；也不把SCAN能力直接等同Hepta NDU收益。

原session限制max_changed_frac=.2、max_ops70、max_rank8、max_edit_frac/max_rel_frob=null；不用旧task默认值。原run SOFT_FLAGS、queries_used3/finalquery1保留；历史check fixed2567与最终test fixed2563不同。原命令将child在内存比较canonical SHA，并没有完整child存盘重载，不冒称该验证。

代码MIT，SCAN文本BSD3；HF数据卡许可尚未单独读，不混同。NumPy2.5.4轮子已精确固定，不动共享ROCm venv。hatchling未被原lock固定，必须保留实际setup日志/安装闭包，不能声称构建链全锁定。原child固定4threads/8GiB AS/300s；单CPU affinity仍保留4threads，顶层--threads1不能改child。

原子attempt只执行一次，完整command360s/H420s，subreaper回收另建session子程序。缺最终权威回执仍UNKNOWN，0自动重跑/改seed/改batch。SOURCE_BINDINGS/HF_ORIGINAL_BINDINGS/PROTOCOL列完整身份和适用边界。

一手入口：https://github.com/Gen-Verse/WeightCode/tree/297c24db4b63c09a78d3552ac5f90865eaf95c9a ；https://arxiv.org/abs/2611.25476v2 ；https://huggingface.co/datasets/Boom5426/WeightCode/tree/4c27541829737b8a4c438634d12792043409706d ；https://docs.astral.sh/uv/reference/cli/
