# inverse-add64 V2：复用首次原 ELF 的 48 项资格

## 原失败事实完整保留

原 key wsp601614-hia-inverse-add64-48-20261221-v1 已唯一执行，外部工具 6ad1ea 正常返回 exit1。原 HIA 已完成1次assembly、3次verify、2次emit、1次compile和2个原linker子进程；保存 ELF 为46952 B，SHA256 ec92e22245338bfbed1837743bebb6ea8ab7b412e11458a252d9bdfcf20d4fa4。

失败发生在 case_factory.make_cases：拒绝用例的 seed 声明 struct.pack('<8Q',…) 却只给7个值，少一个 reserved 0。它是本次资格驱动的实现缺陷，不能归因于模型、科学数据、HIA 算术或工具环境。完整32条接受例的局部构造先于该异常，但 factory 整体未返回；这段准备工作未单独成功计时，不当作无成本。原 factory intent1/return0、reference0、target0、target library load0，故没有重放先前原生效果的问题。

原 worker RESULT 为3785 B / 7daa2bbec489dcc457bba35365ae6746a4de43bc7f4311bc70c8fe7c096bf208；LAUNCH_RESULT3069 B / 87a54e2ed74c78d836a6ff9aeb9f85b8dbc78f4f02ae34289f4f21ab28b01c5c。原父收集器因 CASE_INPUTS.json 不存在而记录 collection_complete=false 和 unknown_execution_prefix=true。保留这些原字段、原 traceback、原 claim、原源码和所有输出；不将原尝试改写为成功或“完整收集”。

另有独立的来源限定结论：完整已知 source、末事件 before_fixture_factory、worker明确异常、正常 wait4 和外部 exit1 共同表明这是 pre-target failure。该结论不抹掉原 collector 的 unknown 标记。原件20成员 ZIP已由根保全Library，ID libfile_fde3_f-6d7ed81561a481918ce775de0d53a56c_8da960a3c0b48191a74898256d846263。

原真实成本保留为 parent CPU0.231795317 s、wait4 child0.562253 s、aggregate0.794048317 s、父终态前wall0.787691107 s。新 V2 实际成本将另计，不能用新预算覆盖或扣除历史成本。

## 唯一最小 fixture 修正

在独立 V2 目录，只将原 seed 的七项补为：

    magic, 1, 64, one_word, 0, 0, 0, 0

接受例原 pack 已是8项，没有修改。输入8字语义仍是magic/version/length/t/c/reserved3；reserved offset40/48/56、t offset24、c offset32，拒绝 mutation 的 field offset 不变。源级静态 AST 检查只读两处 pack 的实参数量和一处 pack_into 的实参数量，没有调用 struct.pack、factory、参考或 native。

原32个接受/16个拒绝字面矩阵、前16个预给阈值、独立参考及 layout 全部原字不变；不新增/删除/重挑用例。N 同时独立静审字段与原字。

## 新 key 与原件继承

新 key 为 wsp601614-hia-inverse-add64-48-no-build-20261221-v2。使用独立 claim 和 execution_root；保留原 key/claim 不复用，旧 output 只读。这个新合同须根节点审阅后唯一派发，不是自动重试原请求。

retained_build.py 在任何新的 factory/reference/target 前，逐完整字节读取并绑定：

- 原 protocol/request、原 claim、根原始外部工具 request 和 exit1 返回；
- 原 RESULT、LAUNCH_RESULT、COMPLETION 及原 incomplete OUTPUT_MANIFEST；
- 原11条事件及计数、两条完整正常 linker 记录；
- 原12个manifest文件的完整字节，包括 source core、machine text/object、ELF、stdout/stderr与preflight；
- 原 ELF ABI inventory、两个exports、两个imports、完整foreign profile及原“尚未执行”claims。

原直接 machine source、Core、object和ELF有明确SHA链。这里读取并验证旧 BUILD_RESULT/ELF 原件，不运行新的 ELF inventory工具、不parse Core、不重建机器码。原 ELF 只按全字节拷贝进新 execution，以新副本加载一次；拷贝和原文件都全SHA核对。旧 ELF 的来源是已完成构建，不能在新48成功前称为已资格算术。

原165输入全体继续作只读身份绑定，并加入新驱动、方法、原失败控制与原件。主机 Python/libc/libffi 等使用原 private=false 平台来源；不会把UID65534的解释器误套任务UID1000/0600规则。源码、输入及原失败树前后全字不变。

## 新计数与累计计数

V2不导入 hepta 编译器；源码没有assembly、verify、emit、compile或link调用。相关新增计数全部0，方法中保留为0的计时槽不是新的计时结果。末尾再次拒绝任何 hepta.* 导入。

V2最多一次 retained-build 字节绑定、一次 factory、一次 ELF load、48 reference与48 target。32次成功参考累计最多2048二分比较及32次bookkeeping divmod；16次拒绝没有二分或divmod。仍是144 mmap、48 readonly和144正常close。147个durable事件为：1 prior-build readback、1 factory、1 library load、48 before-reference、48 before-target、48 target-verified。

如果 V2 完成，则累计两个资格尝试只有1次构建链，factory intents2/returns1、48 reference/48 target；不会写成96项科学调用。原 failed factory 的部分构造成本依旧保留未单独测量状态。

V2工厂返回后每例先保存完整 reference raw返回；target返回后先保存完整实际页和完整u64，再判断。任何拒绝、不匹配或异常停止原次，保留已有前缀，不用新key自动填补。父保存字节验收器只按新计数调整，其144完整frame/原字/guard/符号条件仍与V1相同；没有二次数值参考或target执行。

## ABI、范围与资源

目标仍 wsp_inverse_add64；六u64 FFI字（3个pointer/length对），input/output/workspace 64/64/832 B，完整u64返回。完整exports ip_bitlen64 与 wsp_inverse_add64；helper外部调用0。冻结原 Linux x86_64 LP64/LE/glibc2.41 数值平台。目标只读有限binary64原字，|t|、|c|严格小于2^508；数值±0合并与输出规范、全26limb sticky和拒绝先于store规则不变。

资源沿原封套：CPU30/31 s、worker alarm40 s、父 wall45 s、AS1 GiB、file4 MiB、streams每条128 KiB、worker7 MiB、execution8 MiB，最低free64 MiB，claim单独64 KiB。没有提高限制；取消编译后输出逐项清单另列，三 raw流仍1778688 B。父最终wait4+自身CPU及真实wall验收仍保持；collection wall是观察而非持续外部硬kill承诺。

普通异常/预算清理只处理本任务观察到的子进程；没有故意崩溃或故障注入。本次没有新model/head/Actor/DP/BFS/训练/参数候选、没有旧52/56/9093/all147复测，不激活live provider。

## 完成范围

48全过只建立该固定矩阵的计算正确性与有限原件保全事实；它不是全域机器refinement，也不等于原18117次真实inverse-add已原生完成。原完整source域证明、数学逆像、真实数据来源、未来planner/质量/NDU均分别绑定。对任何本次失败都保留真实负结果，不能只发布已通过前缀。
