# X230 固定源码 F64 Runtime 构建完成

唯一 job `1a29d1a1c58-d253-939e` 已通过本次冻结的构建、资源、输入身份和清理门：H durable exit0，日志完整、持久，未取消、未超时、未自动重试。本事件 binary执行、MCP、HIA native、模型、测试、生产安装全部为0。构建成功不能代替后续F64参数事务资格。

## 实际二进制

| 字段 | 已核值 |
| --- | --- |
| 主机/路径 | `x230:/home/qian/HeptaWspRead49X230Build0b80V1/retained/hepta-runtime` |
| 字节数 | 61,627,936 |
| SHA256 | `1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52` |
| 独立正式 file_info | UID/GID1000，mode0700，nlink1，完整SHA相等 |
| 固定源commit | `3c9ee04059f2e9b5f7258b9f1ed7fa6e80e8283d` |
| 固定源tree | `0239a5b8aacf88df4aad5a074962e19b7486b4a6` |
| 新profile | all-features，release opt0、LTO false、codegen-units1、debug0、strip symbols |

Cargo输出原有两个hard links。驱动先核原字，再复制成独立单链接文件并复核；删除原target/tmp后再次完整核保留binary。随后正式file_info独立读取完整61.63MB，确认相同身份。它是新构建，不是旧ROG binary；历史2971/2926测试没有在本新profile重跑，不能借用成此次执行资格。

固定准备源、首次失败、输入续接和构建封套在 Runtime commit `9690ca006e8243e41c789b0bf4f5cb9095f000e7` 的 `experiments/weight/read49_f64_x230_build_20261221_0b80/preparation_v1`。本次协议SHA `bdd8b23316694cd4fbdc3b1e101440204e682c01cae2fd1f8d6320eda9d3f3eb`，驱动SHA `072ec12d24eb65bed4a4bc50ed650b2e7efeffb6c92b17934044cb4fbb426785`。

## 资源、源身份与清理

终末stdout在RESULT及输出/父目录fsync后记录 whole-cgroup CPU **334.453017s**、wall **341.316253066s**，qualified/resource_pass均true。stdout flush后又检查预算；H durable exit0完成最后验收。RESULT稍早统计self CPU18.533038s、waited children315.436562s、whole-cgroup334.451817s。self RSS峰32132KiB；子进程累计峰3697136KiB，不是单阶段独立峰。

实际cgroup为1CPU、4GiB。初始MemAvailable5973049344B和free disk3898925056B只是观察，不是资源预留。5秒轮询的target/tmp最大观察逻辑量987295476B；最终清理库存**2713文件、495目录、1034493075逻辑字节**，不能把采样值当真实瞬时峰。完整清单660042B，SHA `24415827f10edbad1af6af292c7f13ab13e7d56fbb32df125eec0971f846599b`。

Cargo退出后及清理前的有界原SID/PGID观察均无存活匹配和错误，没有额外信号。仅删除本次新target/tmp，旧退役路径未动。源1137文件/27382626B、vendor14517文件/385885422B与私有Cargo配置前后全部相同，前后JSON也逐字一致。这是完整身份检测，不是物理写拒绝，也不声明全部动态库冻结。

## 完整原件和运输

9个原输出封存为125190B ZIP，SHA `068a830f1c571828631513fd5f96c2aa20cbd5705f7b46cfa0e053ac5c052f8d`，解压688233B。全部成员CRC、长度、SHA及已有本地原件相等，2713行清单已完整回收。核心RESULT14187B，SHA `e9b2ddf5a6b7f1bbcb2e4ce70b6faccc2f64e76678985c716ea67bdd1fa96f6f`；正式H终态、572B完整stdout和独立file_info一并保留。

只读元数据打包 job `1a29d268d0e-d253-94a4` durable0，receipt前CPU0.020507158s/wall0.021484806s，0binary读/编译/模型。它不含全部外层启动、网络运输和file_info成本；总回收成本不能写成零。原SSH只读超时/连接拒绝保留，成功运输没有重跑原构建。

binary仅保留在上述自有远端路径，不包含于Git或125190B元数据ZIP。完整依赖清单见准备提交索引；本批不重复依赖源码，也不据此宣称Library保存或生产发布。

## 后续范围

下一步仅准备新F64正式Rust MCP事务：实际HIA输出为replacement唯一来源，F64原字、49 changed/147 protected、父/候选/代际/CAS全部绑定，验证后原生逆编辑与正式restore恢复完整父字。实际host/profile/binary单独审阅；科学失败回执继续拒绝。0新模型/DP/训练，不碰生产。已有F32、旧READ49 raw-buffer和本次构建各自保持明确边界。
