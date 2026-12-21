# real319 V3：剩余常量与记录轴静态核对

本记录只使用已保存的 STATE、inverse18117、projection9093 原字和已冻结源码。2026-12-21 的一次有界 header 普查仅读取固定记录头与计数；没有导入或调用 `bind_saved_rows`、`join_all`、数值 decoder、逆像、投影、参考或原生目标。完整数据 SHA 先核对。普查读取22件42,680,942字节，CPU 0.358139854秒，另列为元数据成本。

## 1. 全部行与活跃参数族是两种轴

原 geometry SHA e7165d353240dde045c6a2c7b6130fa15029bbab5b336b0b55480fdedb3306be 的147族保持完整。有原rank域的95族恰为range(98)去掉25、29、78，分行47、48、0。

319状态均保存三行cache，因此cache总957。原header逐行实测：

| Q行 | cache行 | target合法且有competitor的threshold行 | 实际保存suffix行 |
|---|---:|---:|---:|
| Q1 | 319 | 123 | 123 |
| Q2 | 319 | 69 | 69 |
| Q3 | 319 | 24 | 0 |
| 合计 | 957 | 216 | 192 |

第三行有24个原threshold，但没有活跃变量族，所以producer未保存这行suffix。V2的192错误来自把两种记录数量合并。V3仅将threshold全量预期改为精确216；suffix192、完整三行输出及每行结构门保持。

## 2. 保存页与数组长度

10页各64字节页头，319个state每个28,416字节，共9,065,344字节。每state的4,096字节共享区域为：64头、48字节六Q、384字节H48、3×1,176字节cache、72字节reserved。其后95×256字节family，合成28,416。

每cache为16字节头/threshold、48×8 products、49×8 prefixes、48×8 suffix，共1,176。全部products为45,936字、prefixes为46,893字、H为15,312字、固定0/4/5为957字、六Q为1,914字。完整parent Q147 F32为588字节，精确bit升格仍147词。原H文件122,496字节；原每state50词forward为127,600字节。这里只核存储维度，不重新计算这些词。

## 3. 原inverse18117轴

原header计数：phase0 bias192，phase1 product9,024，phase2 prefix8,901，合计18,117；后继输入依赖17,925，恰排除每条suffix链的初次bias。192条suffix×48槽=9,216个保存返回槽。五个原物理页每页64头，最多4,095条×1,024字节，完整18,552,128字节。

`saved_native_join.inverse_axis`按state、row、bias、j47到1、该行活跃feature-prefix的原次序遍历；只有存在suffix时发出bias和47项倒序步骤。Q3没有suffix，因此不会凭24个threshold产生新inverse项。其余prefix仅kind1/2；本原件kind1=8,901、kind2=0。所有原硬编码192/9024/8901/17925/9216保持。

## 4. 原projection9093轴

family总30,305，原kind1=8,901、kind3=192、kind4=21,212；kind2和kind5为0。故实际projection总9,093，product8,901、bias192，非projection21,212。五页最多2,048条×1,648字节及64页头，完整14,985,584字节。只读header计数与原18117/H26来源逐SHA相符。

仍按原source保留N、H符号和closed/LE位；V3不执行生成N、除法、逆像或projection来提前证明任何结果。它也不把Q3的24threshold添加到原已完成9093轴。

## 5. 新目标ABI与保全长度

原qualified布局给出：

- 输入256字节头+1,176字节Q147+319×416=134,136字节。
- 完整output64字节头+319×2,608=832,016字节；每state为64字节六Q头+3×848行。
- 848字节行=64行头+48×8products+49×8prefixes+8bias。
- 三mapping大小135,168/4,096/835,584；每个完整frame另64头，共974,912。
- 三frame加两join：3×974,912 + (64+18,117×128) + (64+9,093×128)=6,407,744字节。
- inverse join2,319,040、projection join1,163,968；这些只是完整原字连接记录，不包含新的原生旧核调用。

这些长度由ABI与固定轴推导，并与冻结scope/worker/checker一致。原19项文件caps合计7,097,440字节，在worker8MiB门内；整体16MiB、父FSIZE32MiB、子FSIZE4MiB不变。

## 6. 运行与验收常量

静态调用顺序仍为1次完整历史绑定、1次保存页序列化、1次ELF加载/target、1次完整历史字节join。成功路径12events、1CALL_RESULT、3mapping分配/关闭、2只读保护、6fegetenv和2fesetenv；这些是尚待V3实际执行核实的预期，不能由本审查登记为已发生。

完整u64返回、高32、actual/expected三个完整mapping、input不变、canary和全部MXCSR前后相等门不变。五commitments与新协议第5承诺仍保留。CPU45/46每进程与父+wait4总45秒、55/60/70秒边界、AS1GiB和free门不变。所有旧原生、参考、编译、Actor、DP、训练均0预算。

## 7. 结论边界

除V2把216 threshold误写192外，本次静态审阅与固定header计数未发现其他轴数量/长度常量矛盾。此结论不替代V3目标执行、输出全字比较、fenv或资源门；没有先运行后继decoder/join来规避失败。每份记录的数学正确性承接已资格producer/原生原件，不由header计数新证明。
