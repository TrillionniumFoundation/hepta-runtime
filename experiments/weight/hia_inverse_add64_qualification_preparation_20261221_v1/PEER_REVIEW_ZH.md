# inverse-add64 独立静态审查（v1 问题及 v2 修订）

## 结论

全文读取 v1 SOURCE_READY 列明的 15 件 75,838 B 并逐 SHA 核对；另完整核对 v2 唯一改名。未导入生成器或参考、未生成 HIA、编译、加载 ELF、求值 fixture/reference/native，也未重算 all147。数学与整数路径未发现实质错误。发现的 v1 SSA 重名已在 v2 修正；当前所读 v2 无剩余静态阻断，但不是实际编译或全域机器资格。

来源根：/workspace/scratch/601614ff46a5/hia_v57_recovery/inverse_add_source_v1、inverse_add_source_v2。完整 pins 和零执行范围见 STATIC_REVIEW_SCOPE.json。

## 已发现并闭合的生成问题

finalfields 包含 negative:u64；原 next_select 又用 b.cmp("negative",...) 定义 next_select_negative:bool。按已读 Block.v/cmp，这是同块重复 SSA，不是实测编译失败。作者保留 v1，只把比较结果名改为 raw_is_negative。独立原字替换断言确认其余源码完全一致。

v1 generator：11618 B / fadc794fcc72bae36f4eb14d52889dead28ff37a51e13fa8d37652762b1e8b24。
v2 generator：11625 B / b8e4fc6d5acfd509a79fd9b1a9dfd4a15cac7950bbb656b4533a8b3f7d367ba2。
diff：606 B / b21b08e50b5264769f7969e7e6b4949ea484614c84c397365066e90e3ce3771e。

## 数学及完整 sticky

取 t 的前一个不同数值 p，合并 ±0。RN64(x)≥t 的下界 m=(p+t)/2，t 原字最低位为偶数时闭，否则开；这同样适用于负数、二次幂非对称间距及 normal/subnormal 邻接。两种零的 p 均为负最小次正规数。

I(w)=value(w)·2^1074，N=I(p)+I(t)−2I(c)。t,c 严格小于 2^508；p 可恰为 −2^508，内部解码仍覆盖。故 |N|<2^1584，26×64 位足够。四槽保存完整 magnitude；carry/borrow 遍历全部 26 字，比较决定减法方向，signed-zero c 不改变整数差。

k=max(bit_length(|N|)−53,1)。两字窗口取得至多 53 位商；sticky OR 全部低整字和最后不足 64 位，bits=0 的 mask=0 不抹去先前整字。k≤1531，窗口和扫描均在槽内。k=1 且 q<2^52 时 subnormal 字为 q，否则 biased exponent=k、fraction=q−2^52，精确表示截断幅值 q·2^(k−1075)。

正 cut 在 inexact 或 open 时走 next；负 cut 只在 exact 且 open 时走 next。不精确负 cut 的 −floor 已在 cut 右侧，不应多走一格。零输出规范为 +0，输入 ±0 原字不动。N=0 的通用处理正确；有效输入下 m 严格在相邻数值之间，而 c 是 binary64，所以 N=0 实际不可达，无需造例声称覆盖。

## 字面期望和独立参考

前 12 个字面结果由最小次正规单位 ε可直接核对：零中点 −ε/2，奇数次正规下界开、偶数闭；加减 ε 后均与声明的 ±ε/+0 一致。最后四个字面结果：
- t=1,c=0：q=1。
- t=1,c=1：闭 cut=−2^-54，字 bc90000000000000；不能用 t−c=0 代替逆舍入。
- t=1+2^-52,c=1：开 cut=2^-53，故字 3ca0000000000001。
- t=−1,c=−1：闭 cut=−2^-53，字 bca0000000000000。

以上是纸面推导，没有调用参考。其余接受例的实际结果仍未取得。独立参考用完整有限 numeric rank 构造 p，并以 2I(q)≥N 或 >N 二分，不共享目标 quotient/sticky 或旧 Arithmetic。rank 数少于 2^64，最多 64 次谓词；当前 cut 范围保证最大有限值满足谓词。原 exact_rounding.py 的 lower_rounding_cut→ceil64 也同义。

## ABI 和范围限制

length→header/reserved→t 域→c 域全部在首次 store 前；预检拒绝保持 output/workspace。内部失败可留部分 workspace，不能视为完成阈值；成功 DONE 最后写。独立、不重叠、有效地址、小端 64 位 borrowed-buffer 仍是 host 前提。

实际 u32 core/u64 wrapper 状态、导出集合、生成物和编译闭包尚待冻结资格验证。计划 48 调用只含 32 接受、16 预检拒绝；不覆盖内部 5/6、不继承旧 H26/9093，也不是全输入机器证明。真实 head 仍须范围/RNE/有限中间量/顺序/first-legal tie 的外部合同。数学接口不认证模型、状态、law 或 NDU。

最终意见：v2 可继续准备独立有限资格；当前仍 SOURCE_ONLY。未更改域、案例、预算、请求或科学数据。

