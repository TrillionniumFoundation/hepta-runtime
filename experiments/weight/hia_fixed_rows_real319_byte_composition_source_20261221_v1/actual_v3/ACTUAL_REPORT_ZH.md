# real319 V3：原生行构造与已完成 inverse / projection 原字接合通过

**V3 唯一正常执行通过。** 一个保留 ELF 调用处理319个保存状态的全部三行Q，生成45,936次RN64乘法与46,893次RN64加法所对应的products、原顺序prefixes、完整六Q和competitor threshold。完整actual与expected frame均为974,912字节，逐字相同，SHA256为0638adbd63565cdd24050da373c95abb762db3c3c1106624e6bd948c3ceaccd6。

随后完成原18,117项inverse和9,093项H26 projection的原字接合。这些旧核未重跑；中点N生成与全局区间聚合仍留在宿主，因此本结果是指定保存数据上的有限组件接合资格，不是整个原生planner或新的模型质量结果。

## 1. 实际身份与有限范围

科学key为wsp601614-hia-fixed-q147-rows-real319-saved-composition-20261221-v3。冻结协议175,257字节，SHA256 2e6ef37c2f097a9459ae8ec2708c05b15edc7daa40e4e24e3fe043af217272a0。原生导出为hia_fixed_q147_rows_v1，复用38,432字节ELF，SHA256 02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739；没有重新编译、链接或生成目标。

根节点原工具链18976b / session94630 →70b0e7返回exit0。worker RESULT为7,470字节/80f65b14b1ffcffb1b2f46abb4dee997daa61375a73feebe0bab68bae857852d；LAUNCH_RESULT为2,304字节/27a57bb76e6b5368cabfa49d8d820f09ad7e24b98666aa499888e73ec5ceffb8。完整collection=true，unknown=false，cleanup为空，自动重试=false。

输入固定为原563a Q147父、同一保存H48、原world/mask与原all147 STATE页。Q1..3来自563a的software-RN64保存计算，只有STOP/两个terminal的0/4/5词继承e6原forward。实际保存对照中，563a与e6的Q1..3槽有785词不同，说明两种完整六Q来源不能互换；这个字差本身不作质量判断。

## 2. 完整输出与来源接合

| 实际项目 | 完整数量 |
|---|---:|
| 状态 / Q行cache | 319 / 957 |
| product / prefix词 | 45,936 / 46,893 |
| 六Q词 / H48词 | 1,914 / 15,312 |
| 全部threshold行 / 有suffix行 | 216 / 192 |
| family记录 | 30,305 |
| 原inverse记录 / 真实保存suffix依赖 | 18,117 / 17,925 |
| 原projection记录 | 9,093 |
| 新ELF加载 / 新target返回 | 1 / 1 |
| 新reference、编译、旧native、Actor、DP、训练 | 全0 |

threshold三行计数为123、69、24；suffix三行计数为123、69、0。第三行无活跃参数族，但其24个threshold仍属于全部三行构造输出。

inverse接合保持192次bias、9,024次suffix-product、8,901次prefix；后继t绑定此前实际保存返回q。projection接合保持8,901个product与192个bias。所有旧完整record和workspace仍以原字保留，未重新运行它们的数学参考。宿主只字节升格147个原F32参数、读取/序列化保存值，以及把已完成证据连到本次实际构造输出。

## 3. 返回、缓冲区与浮点环境

实际完整u64返回为0，高32位为0。三份完整frame——初始、期望、实际——合计2,924,736字节；actual与expected全字相同，两个只读输入mapping和所有guard/padding保持，输出改动限定在声明区域。

实际分配3个独立mapping、2次只读保护、3个全部关闭，无close error。6次fegetenv与2次fesetenv真实计数吻合。目标前后全部MXCSR为0x1f80；caller原0x1fa0完整恢复。完整32字节观测原件保存，资格标准仍是既定控制与完整MXCSR合同，不能泛称跨平台全fenv证明。

12条durable events与1条CALL_RESULT完整保留。167项输入的before/after检查文件逐字相同；所有实际导入源均绑定到冻结原字。

## 4. 两次失败和累计成本

| 请求 | 实际结果 | child wait4 CPU | parent CPU | 两者合计 |
|---|---|---:|---:|---:|
| V1 | 原生前错误要求95族跨三行 | 0.699180 s | 0.511217463 s | 1.210397463 s |
| V2 | 原生前把216个threshold误写192 | 1.282472 s | 0.417879990 s | 1.700351990 s |
| V3 | 一次target和全部接合通过 | 1.782011 s | 0.834764297 s | 2.616775297 s |
| 累计 | 两次失败加一次通过 | 3.763663 s | 1.763861750 s | 5.527524750 s |

表格按九位小数显示，原日志浮点字段完整保留。V1/V2均为正常exit1、完整收集、无unknown，ELF加载及native intent/return全0。其费用不因修复清零。

V3 child wall为1.842714029秒，launcher终态前wall为2.648296934秒。worker自身CPU为1.645498160秒；它包含输入读取/绑定与字节接合，是child wait4范围的一部分，不能重复相加。目标观测包围区间CPU3.385644毫秒、wall2.724980毫秒，包含fenv设置/读取/恢复，不能当作纯kernel时延或据此宣称加速比。

额外after-only成本单列：有界header计数CPU0.358139854秒；完整原件归档CPU1.350003417秒；独立已存字节复核CPU0.428442478秒。准备、Library/Git运输及团队其余历史成本并未在该5.527524750秒科学请求汇总中穷尽。

## 5. 完整保全与独立只读复核

29个实际文件共6,677,886字节已全量保留。原manifest覆盖终态生成前26文件，另加manifest、LAUNCH_RESULT和COMPLETION形成29，未混淆两个计数。所有worker对象清单、总写入字节、poison为空、event顺序、三个mapping完整原字、原inverse18,117个完整record与projection9,093个完整record均在独立after-only核对中通过。复核没有调用目标、decoder或数值参考。

完整41成员实际包包括29实际文件、持久claim、两件根节点原件、完整181成员冻结准备ZIP（含167输入）及V2完整失败包：

- Library：libfile_fde3_f-82885a770f008191acaa5fc4db412915_8da960a3c0b48191a74898256d846263，版本0。
- 文件：Hepta_Real319_V3_Actual_Complete_Originals_With_Preparation_20261221.private.zip。
- 大小：14,191,197字节。
- SHA256：bc281b9cd9e9068493863261db0f90509eb525be773683f9ff0fecca6fb81903。

V2完整失败另存Library libfile_fde3_f-9d942cc2a49c819195fcd76d2183bdf9_8da960a3c0b48191a74898256d846263；V1完整失败仍为libfile_fde3_f-0ffde288877c8191b9ad08cc36dcca5a_8da960a3c0b48191a74898256d846263。所有版本、归档SHA与实际Library返回/attrs均保存。

独立只读审阅为INDEPENDENT_ACTUAL_BYTE_REVIEW.json，9,355字节，SHA256 56498cad9322cf40aaadadf94f359c3dd8369a64b20b798a411b48f5617741e3。它不覆盖任何新参数或新状态。

## 6. 剩余原生接口

现已实际闭合固定行构造、inverse-add与H26各自的有限原生功能，并把它们的同来源原字接在一起。仍缺少将新阈值与prefix直接变成有符号中点分子N的原生实现，以及把各state/family局部rank区间做全局交集的原生组件。下一步只准备这两个小接口的源码与明确ABI，不重跑已过目标、不新增科学dispatch。

本次所有quality、NDU、full-planner、live-MCP和production标志继续为false。也没有把原563a这一有限轴推广到新1569根闭包、6目标或任意新checkpoint。
