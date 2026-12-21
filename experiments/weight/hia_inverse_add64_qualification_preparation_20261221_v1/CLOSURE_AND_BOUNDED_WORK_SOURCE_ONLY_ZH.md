# inverse-add64 的链闭包与有界工作量（纯源码推导）

本说明绑定 v2 生成器 SHA256 b8e4fc6d5acfd509a79fd9b1a9dfd4a15cac7950bbb656b4533a8b3f7d367ba2，以及 shared147_inverse.py fcf41149a2abd946816a1e94f6cb3283c12ea2d77b5081538bbe0fb559c89ed4。没有生成或执行目标来验证本推导；已批准的一次文本生成、随后有限编译资格与真实链资格仍分别计数。它补充原 METHOD 第 5 节，不改变任何源、ABI、案例或上限。

## 1. 固定前缀可直接用 RNE 单调性界定

设 B=2^500。原合同给每个固定 weight 和 bias 的绝对值不超过 B，保存 H 的绝对值不超过 1。固定 product 的理想乘积在 [-B,B] 内，B 是 binary64 精确值，RNE 单调，所以舍入后的 product 仍在 [-B,B] 内。

prefix_0=+0，prefix_j=RN64(prefix_(j-1)+product_(j-1))。对 0≤j≤48，jB 都精确可表示。归纳得 |prefix_j|≤jB；最后加 bias 给 |score|≤49B。这个粗幅值界不需要把舍入误差逐项相加；计算的逐字身份仍依赖指定 RNE 运算次序。

STOP/Call/Put 在原源中另逐字验证绝对值≤B。固定 competitor 因此满足 |s|≤49B。用于 first-legal tie 的门槛是 s 或 next_distinct(s)，二者都满足 |t_0|<50B。这里只界定已有选择规则，不重新选择 competitor 或 target。

## 2. 单个 inverse-add 的统一加性幅值界

对入口已要求的 |t|,|c|<2^508，p 是 t 的前一不同数值；p 可以恰等于 -2^508。该范围相邻 gap≤2^455，故 m=(p+t)/2 满足 |m-t|≤2^454。

令 a=m-c，则 |a|<2^509。严格或非严格向上 binary64 投影的结果 q 满足 0≤q-a≤2^456：即使 a 本身是一个字且 cut 开放，最多前进一个数值格；本范围最大相邻格不超过 2^456。因此

|q|≤|t|+|c|+2^454+2^456 < |t|+|c|+δ，δ=2^457。

本式包含负数、subnormal、±0 数值合并和严格边界，没有使用普通浮点近似。最小有效输入域只为这条界及原语实现提供前提，不代表任意 checkpoint 自动满足该前提。

## 3. 原共享 suffix 与 prefix 链闭合

_shared_suffix 先穿过 bias，然后从 product_47 逆向走到 product_1。每个常数绝对值≤B。任意 r≤48 个 suffix 步后，|t_r|<(50+r)B+rδ≤98B+48δ<99B<2^507。因此归纳中每一步的 t 都严格在入口 2^508 域内。

对 variable feature j（0≤j≤47），suffix[j+1] 已穿过恰 48-j 个常数；随后 _product_winning 只再穿 prefix_j，且 |prefix_j|≤jB。常数幅值总额仍≤48B，所以最终 product threshold 满足

|threshold_j|<98B+(49-j)δ≤98B+49δ<99B<2^507。

这里 49δ<B，因为 49<2^43。各 feature 共用 suffix 的操作数并未变多；证明不要求重算任何保存状态。bias feature 48 的原代码走未舍入 midpoint-minus-prefix，属于另一个已保留分支，不能把它记为 inverse-add 调用。

结论仅覆盖原共享顺序、逐字绑定的固定 parent/H/terminal 及独立单坐标族。未来真实接入仍需对每次输入的 t,c 原字执行范围门，并核完整输出与原保存链；本证明不把已完成 9,093 次 F32 投影扩大为 18,117 次 inverse-add 的实际原生资格，也不认证 simultaneous edits 或 NDU 收益。

## 4. 固定 26 字的访存与循环边界

|N|<2^1584，nb≤1584，k=max(nb-53,1)≤1531。decode 的最大移位为 1530；两字写入最高只达槽内 index 24。quotient 的 whole=floor(k/64)≤23，最多读取 index 23、24。sticky 完整读取至多 23 个低整字和一个局部字，没有截断未检查的余数。每槽为 26 字，范围内留有明确余量。

逐一次成功调用，两个 magnitude add/sub 路径每次均为 26 字，copy 26 字，compare 最多 26 对，bit-length 最多扫描 26 字并执行一次至多 64 次右移的标量 helper。参考 bigint 二分每个接受例最多 64 个谓词；32 接受例共至多 2,048 个，另有 32 次工作区 bookkeeping divmod。16 个预检拒绝不进入搜索。

直接按源码访存结构计，一个成功调用最多有 234 次 workspace u64 读取、84 次显式 workspace u64 写入，另有 832 B 的完整初始化、8 个 input u64 读取和 8 个 output u64 写入。这个保守组合可以同时高估互斥或数据相关路径；它是源码上界，不是采样性能测量、整机成本或编译器指令数声明。

内部 carry/borrow、nb、q/k 和 pack 拒绝在上述数学与有效独立缓冲前提下应不可达；仍保留实现的拒绝分支。N=0 也不能由合法 t,c 产生，因为 m 严格位于相邻 binary64 数值之间，而 c 自身是 binary64。有限测试不得通过改 helper、改入口域或伪造有效输入来制造这些覆盖。

## 5. 仍须独立取得的事实

源码推导不能证明编译器翻译或机器执行等价。还需真实生成文本的完整身份、原 99 件 compiler 闭包、当前主机/链接器原字、完整 ELF export 集与借用缓冲 ABI；随后只运行被冻结的 48 例，保留全部 u64 返回、64 B output、832 B workspace、input 和整页哨兵。只有后续另行绑定真实保存链并逐字通过，才能将原语接回原 18,117 次宿主 inverse-add 的范围。
