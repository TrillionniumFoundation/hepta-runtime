# real319 V2：精确原95轴的来源绑定修正

本次是新的单次正常资格请求，SOURCE_ONLY。V1 原 key、claim、完整失败、实际资源成本及 Library 原件保持不变。本目录不执行 target、reference、Actor、DP、编译器或旧资格。

## V1 的可证明失败与最小修正

V1 已正常 exit 1，unknown=false，full_collection=true。原历史来源绑定返回后，saved_rows_adapter 在 STATE 解码入口之前把“95 个非空族”错误加强成“三行均有非空族”。完整 geometry SHA e7165d353240dde045c6a2c7b6130fa15029bbab5b336b0b55480fdedb3306be 只声明实际147轴，其中有效轴恰为 range(98) 去掉25、29、78；三行计数为47、48、0。

V1 实际 ELF load intent/return、target intent/return 均0，saved_decoder intent1/return0；其 libc handle 与前置 profile、全输入/历史字节核对已有成本。实际 child CPU0.69918秒、parent0.511217463秒、合计1.210397463秒；原数据、模型或机器核没有由此被判失败。

V1 全27成员档已由根节点保存，归档72192B / SHA5b142036f4f630953e0a49643f93940bc81e2ca2ab671cf8c42f905e21a5b7f2，Library libfile_fde3_f-0ffde288877c8191b9ad08cc36dcca5a_8da960a3c0b48191a74898256d846263。这里引用原保存身份，不重复create该档，不重标原结果成功。

V2 的科学源仅改 saved_rows_adapter 中这一条资格 predicate：要求完整 active tuple 精确等于原95轴。另 runtime_binding 仅换独立 key 后缀v2。其余11个运行源、三个数值输入/输出 ABI、原 ELF、原数据、数值控制、比较门、调用数和资源上限不变。V1_TO_V2_SOURCE.diff保留完整两文件差异。ACTIVE_AXIS_METADATA_ONLY.json仅解析完整 geometry 元数据并核同SHA，不调用 STATE decoder，不重算任何阈值/前缀/inverse/projection。

第三行没有有效参数族，不等于省略第三行读出：新 target 仍构造全部319×3行、45936个RN64乘和46893个RN64加，完整6Q/mask与三个row缓存全部比较。有效族轴只决定原95个参数约束记录和已有 inverse/H26 输出对接，不据此删除任何输入或输出行。

## 唯一新调用与旧原件组合

新 key：wsp601614-hia-fixed-q147-rows-real319-saved-composition-20261221-v2。
新 execution 和 claim 都独立且 create-only。旧V1已终态不再启动。

仅加载原已资格的38432B fixed_rows ELF，SHA02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739；唯一 target call处理完整319状态。0新parse/verify/emit/link，0新参考。0旧36、48、9093、18117 target重跑。

权重为原563a Q147 的147个F32存储词按整数位精确提升为F64；H48为原同批 e6 保存H并另有完整非Q来源绑定。完整6Q里的actions1..3来自原563a软件RN64顺序读出，actions0/4/5才来自保存e6 forward的固定STOP/双terminal。不把 e6 的Q1..3拿来当563a期望，不把H来源改称新body。

输入期望 products/prefixes/threshold/score 全部来自原STATE页的完整缓存，单次 byte decoder负责按ABI重排和校验来源；不在宿主重算该数学。新的三个frame（输入、期望、实际）完整保全。原18117 inverse输出按字节连到新的实际products/prefix/cut；原9093 H26 frame按字节连到原分母和numerator。两个join都必须全条完成，旧17925个actual suffix依赖不重算，不把历史字节组合称作本次新执行旧核。

新 native midpoint N、全局区间聚合、全planner、NDU、质量与生产入口仍为false。V2通过也只关闭这一真实保存输入的行构造与已有证据组合接缝。

## fenv、返回与保存门

保持原六u64 buffer ABI、完整u64返回、高32 wrapper、三独立mapping、canary与只读输入。native观察窗口内所有参数已预构造；文件元数据、durable事件和计时在窗口外。固定完整MXCSR前后等字门，不降低到只比较控制位；保存完整fenv并在调用后恢复调用者。

成功固定1target/1ELFload、6fegetenv/2fesetenv、3mapping/2mprotect/3close。所有来源/历史数据/decoder/join/module入口计数保留原合同。异常保留原实际返回、可能调用intent、所有已经写出的frame/event，不自动重试或重新选择路径。

raw主体为三个974912B frame与2319040B inverse join、1163968B projection join，共6407744B；19项worker file cap总7097440B。worker合计8MiB，完整执行16MiB；child单件FSIZE4MiB、parent32MiB。全部原字保存不依赖压缩率。parent既有after-only checker只核完整frame和旧逻辑record映射，不重新调用decoder/数学/旧target。

## 固定资源与后续交付

每进程CPU45/46秒，实际parent+wait4 aggregate必须≤45；AS1GiB/进程；child alarm55、parent watchdog60、外层timeout70；CPU8和nice15保持；无故障注入。执行卷64MiB和持久claim卷1MiB可用空间门不变。normal资源监督不等于crash/recovery实验。

冻结输入仍全部整字读取，包括原138输入对应的实际源、平台文件及科学原件；V2新增绑定旧失败protocol/result/launch/completion/events/claim/terminal与本次metadata审计，精确总账见STATIC_FREEZE_RECEIPT与FINAL_INPUT_BYTE_PREFLIGHT。平台uid/gid和mode独立按实际原pin处理，不要求平台文件归任务uid。

原始请求、完整源、旧失败与新原件索引先保存Library。根节点全文审核差异和全部新pins后，唯一派发新REQUEST。本目录当前0科学；完成后如实合并旧V1已付成本与新V2实际费用，不把失败成本省略。
