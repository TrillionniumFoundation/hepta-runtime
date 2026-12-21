# 真实 18,117 次 inverse-add 原生迁移：实际结果

## 结论与作用域

唯一请求 `wsp601614-hia-inverse-add64-real18117-20261221-v1` 已正常完成：**18,117 次目标返回全部匹配原 producer 保存的阈值字，17,925 个后继输入使用此前实际原生 suffix 返回**。没有重新编译，没有重跑宿主 inverse、参考、模型、DP 或旧资格。

本次闭合固定 all147 数据的 inverse-add 算术和实际依赖串接。固定 products、prefixes、初始比较阈值、允许动作仍来自完整绑定的原保存数据。它不表示完整 all147 planner、模型前向或 live 服务已整体原生化，也没有生成新候选、质量收益或 NDU 收益。

实际 RESULT、LAUNCH_RESULT、COMPLETION、COUNTS、完整输出清单和根节点工具终态以原字发布。全部输入、输出页及工作区在 Library 完整包保全；报告数字可在这些原件逐项核对。

## 原始身份与实际计数

来源是原 319 状态、147 单坐标族，其中 95 非空、52 空、30,305 个状态／非空族记录。绑定原 all147169 成员归档、正常本地控制器终态、36 物理产物及20数据输入，未重新计算原 all147。原 cloud UNKNOWN 不因本次本地成功而改写。

母模型 gzip SHA256：`563ac58c18ffc34e9f5914ec3ad02fa324622e734f8fb55efc266d69ed748a86`。

原 F32 参数字 SHA256：`4646d3717b4f1564a9dc91cdd11b5534aa04f5542b5a420fbfc18b92daf2fa8b`。这些身份不能替换为 e6 或其他候选。

| 实际项目 | 数量 |
|---|---:|
| 一次完整原状态解码 | 319 |
| 原状态／族记录 | 30,305 |
| 具有 inverse 链的状态／输出行 | 192 |
| suffix 原生返回 | 9,216 |
| prefix 原生返回 | 8,901 |
| 目标调用／返回／保存阈值匹配 | 18,117 / 18,117 / 18,117 |
| 实际前驱返回用于后继阈值 | 17,925 |
| ELF 装载 | 1 |
| F32 bias 的整数存储展开 | 3 |
| 新编译、verify、emit、link、私有 helper 调用 | 0 |
| 新宿主 inverse／midpoint／数值参考／F32 projection | 0 |
| 新候选、head、body、Actor、DP、BFS、训练 | 0 |
| 旧48／56／9093／all147重跑 | 0 |

复用的 ELF 为 **46,952 B**，SHA256 `ec92e22245338bfbed1837743bebb6ea8ab7b412e11458a252d9bdfcf20d4fa4`。它与此前 fixed48 V2 的实际资格原字相同。本次只调用 `wsp_inverse_add64`，没有调用额外导出的 helper。完整 u64 返回、magic/version/done、阈值字和缓冲区边界在每次返回后核对。

## 依赖和完整页保全

每条链先由 bias 得到 suffix47，再按 feature47 到 feature1 逆向推进，最后处理该行的 prefix 约束。原保存 suffix[k] 对应 producer 的 thresholds[k+1]。工作器先保存实际返回，再将其 q 字用作后继输入，并与原保存阈值逐字比较。实际 pending 为空，没有重放未知调用。

每次完整逻辑 frame 为64 B头加三个4096 B原始页，共12,352 B。实际 output64、workspace832全部保存。输入页、body外字节及before哨兵先与完整实际页比较；只有已核对相同的固定字节才省略，随后进行全页重建与原字 roundtrip。

每条记录固定1024 B，含完整调用标识、t/c/expected/full-return、实际frame SHA和完整输出／工作区。因此保全体量不依赖压缩率。

| 口径 | 完整长度 |
|---|---:|
| 全部 before + native frame 的逻辑字节 | 447,562,368 B |
| 五份固定record分片，含header | 18,552,128 B |
| 加事件与空fallback的raw部分 | 18,624,768 B |
| 父清单18件完整产物 | 18,802,660 B |
| 根节点完整实际归档 | 18,944,255 B |

每个科学文件小于4 MiB；父单文件上限单列32 MiB。本监督器没有生成归档，归档属于实际终态后的只读保全。

567组批次各有durable intent和commit，共1134条事件。intent仅声明本批最多32次可能调用，不能在中断时当成已返回计数。实际全部commit，fallback为空，无poison、未知尾部或未关闭映射。54,351个mmap全部关闭，18,117次输入页只读设置成功。

全部工作区原字已经保存，**没有对这18,117份workspace重新求独立算术参考**。功能对照是原producer保存的阈值字；完整workspace保全不是全workspace数学oracle。

## 资源实账

| 口径 | 实际值 |
|---|---:|
| wait4 child CPU | 5.475963 s |
| parent CPU | 1.256505312 s |
| parent + child CPU | **6.732468312 s** |
| 终态前总wall | **6.487036767 s** |
| wait4 child maxrss | 62,052 KiB |
| 工作器自身CPU / wall | 5.366944102 / 5.446551577 s |
| 局部native累计CPU / wall | 0.112923781 / 0.156436337 s |

局部阶段包含在工作器生命周期内，不能再次与全进程成本相加。输入绑定、STATE解码、保全比较及完整读取的成本均在RESULT保留。局部计时受粒度、封装和调度影响；没有配对重跑宿主参考，所以不声称加速比。

原封套CPU45/46s、worker alarm55s、parent wall60s、AS1GiB未扩大。实际无预算超限、cleanup signal或unknown prefix。父收集wall在原剩余限额中观测并计入验收，未称另一次硬alarm。

## 独立 after-only 收尾

只用标准库读取既有文件，没有import目标、数值参考或原STATE decoder，没有加载ELF。完整核对：

- 101冻结文件43,808,606 B，包含实际UID/GID/mode/nlink及全部源字节。
- 准备归档103成员、实际归档26成员的CRC、SHA、长度与原文件逐字相同。
- 18个实际产物、9个实际导入模块、原session15289的exit0和完整终态。
- 全18,117记录的完整页重建SHA、u64返回、阈值字、17,925真实依赖、319行保存元数据和567对批次事件。

完整native frame流SHA256：`288755956ae9a1e732d52088d43ef300c5d7483c5ba99571f6eb524a1fc276b0`。

完整实际wire流SHA256：`3647bb677364fbe67831d8a5a1924100a95985037eb4c4911e120e56e1ff5666`。

收尾审阅的自身I/O成本单列，不计作第二次科学运行。

## 失败历史及持久化

此前fixed48 V1在ELF建成后，因7项tuple写入8Q fixture而在任何target/reference前失败；V2修复fixture并复用原ELF后才完成固定48。其claim、错误、collector unknown标志及累计成本均保留于先前提交 `c1be5e6c6180219f75b120b5480b5ca489ebe3d8`。

本次准备另有一次纯metadata冻结失败：root原工具文件0644被当作task-private0600读取。修正为生成完整原字的私有副本，未修改root原文件，没有启动工作器或数值调用。原冻结失败及最小diff保留。审查发现的fallback独立fsync异常需置poison已在冻结前修复，没有故障注入。本次实际18117只有一次，正常成功。

关键Library：

| 原件 | Library ID尾部标识 | SHA256 |
|---|---|---|
| 实际26成员包 | 98a8da941f9481919bc0cf19970da292 | 0d6530300d23acd0c0eea8f353847c1664d4df215c2ea0d18f9c8fee7e3b948b |
| 冻结103成员准备包 | 83534f5f6c70819194a786f8003af526 | d8913943e186b6b0d0d05bacc94db30ee2c13f40a4f7933b486960407cf2de1c |
| 原all147169成员包 | efd0149edca081919cedaf14ba483905 | 1fff3e652b01415cb1899a7d2d89a098f0c2885d74a8c3cee1de4ee45386f639 |
| 独立依赖静审 | 4fcc6205d60881919bfd97db21635235 | f2dd55ad7c9bc8416529a808f38f2ca190fc4c46be55b3a7d49fd6cd01951989 |

完整Library ID、文件名、版本与回执在FULL_LIBRARY_RETENTION_INDEX保留。实际归档名称中的20261220是原保全文件名；科学身份始终是协议的20261221 key，不由文件名改写。

## 最短后继实作接缝

已实际闭合的真实数据组件为9093次F32 projection和本次18117次inverse-add。它们仍消费宿主保存的固定中间量。

下一最小模块应从**同一563a Q147＋保存H48**生成三行各48个RN64 products、原顺序49项prefix缓存，以及完整6Q/mask限定的competitor threshold。随后把实际输出接入已经资格的suffix/prefix inverse-add，再由H26执行variable-mul或bias的最终F32投影。原state codec的缓存可用于after-only原字对照，不能冒充新的独立数学oracle。必须保持原48乘49加顺序、first-legal tie和signed-zero语义。

该模块完成后，再让完整interval结果驱动typed edit，并绑定完整模型、owner generation、验证和逆向恢复。一般26-limb机器证明、当前live profile接入、全局NDU最优和生产准入仍是独立缺口。本次没有执行这些后继步骤。

