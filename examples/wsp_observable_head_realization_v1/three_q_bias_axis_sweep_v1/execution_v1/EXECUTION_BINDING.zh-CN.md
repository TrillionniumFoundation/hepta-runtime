# 实际137角色恢复与三轴唯一owner接线

本包只恢复原字节并准备首次执行。原 H capture、T5 producer、旧参考计算均未重跑；真实三轴代数扫描仍0次。科学源码与source seal b81f626d…全部逐字保持Runtime66c8474bbea0ec1ea9a03957f401ae801aebcfbd版本。

原400个chunk/52包重建26,181,794 B原new32 ZIP，SHA ab5c1ac70d83e25cd89929823b5d58bf17187dbae47578270d44c69757495a40，0.773696633s。另恢复原4,726,291B H ZIP及557,955B T5 ZIP。其后只选读64个INPUTS/FORWARD、32个H49和2个T5证书ZIP成员（98完整CRC+SHA）；加32原world summary、父gzip和元数据，137角色33,995,889B全部逐字核验。恢复不解码状态/模型/class JSON，不解码H值，不做代数/DP。角色物化wall0.441803614s。

实际输入根 /dev/shm/wsp_q_bias_axis_inputs_5177_v1；ROLE_RESTORATION.json给全部137绝对路径及SHA。父gzip保持原完整字节；没有新artifact/candidate。原来源恢复包和科学输入也留在Git，当前只恢复成员，不新生成任何world。

## 唯一活动请求

使用 execution_prepared_v2/ 下owner.py、ACTUAL_BINDING.json、ACTUAL_REQUEST.json、UNEXECUTED_COMMAND.json。v1包装从未启动，原字节保留；v2只在Popen前持久化“可能启动上界1”的INTENT，避免刚启动但尚未写POPEN_RETURNED时被误记为0。科学request ID与唯一claim均未改变，源码没有改动。

owner首先核原13源精确集合/全部SHA、binding、PythonELF；单child使用-I -B，bootstrap仅将已经核定的source目录加到sys.path，避免-I导致相邻模块不可导入。child原程序仍执行自己的source/input/环境核验。CPU0、1GiB、CPU180、科学210s、child alarm225s保持；owner在235s结束等待/发SIGKILL，预留最多5s reap，240s总界。外部timeout240s同时绑定。晚返回即拒收；所有child/source/result状态与PID namespace/start-ticks保留。磁盘或极早setup失败可能没有完整FAILURE，原stderr/partial保留，不重试。

active owner与scientific output的原子目录当前均不存在，没有dispatch。新增包装已AST解析；没有重复16项纯资格。

## 范围和浮点词

所有报告必须表述为“R=1/16盒内三条bias轴的全可表示有限词参考最优”。不是无半径的整轴最优，也不是原F64 Actor或全Q147最优。

binary64_grid.value拒绝全部exponent=2047词（±inf、NaN）；floor/ceil/nextUp/nextDown不会返回无穷词。精确区间超出最大有限数时只裁定无有限词/最近有限词。原signed-zero word在不改动与零收益选择时保留，+0/−0在有理参考中等值，不据此宣称实际舍入程序全部等价。

原点reference动作与实际A任一不一致，原程序只报告对齐失败，绝不切换stored-score anchor。后续真实候选必须另有原完整forward/收益与风险门；本owner不能编码checkpoint或采用生产模型。
