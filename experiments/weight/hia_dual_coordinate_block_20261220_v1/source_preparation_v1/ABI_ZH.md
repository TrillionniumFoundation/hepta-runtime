# HIA finite dual-coordinate block ABI v1

本文件定义源码级精确布局。字序均为 little endian u64。F64 一律传原 uint64 位字。没有 F32 权重输出或模型写入。

## 导出和借用

目标 Core 签名：
hia_dual_coordinate_block_v1(g:readbuf,expected:readbuf,out:mutbuf)->u32。

保留 borrowed-byte wrapper 物理 SysV ABI 为三个(pointer,length)对，六个参数；返回寄存器必须按完整 u64 读取：高32位是wrapper状态，低32位是Core返回码。正常进入Core时高32位为0；wrapper拒绝时低32位为0，高位1/2/3/4分别是extent/null/address-overflow/alias，不进入Core或修改输出。

g、expected只读，out可写，均同步借用。原wrapper要求out与每个非空输入区间不相交，允许两个只读输入区间彼此重叠；冻结功能driver将为三者分别分配独立区间。wrapper只检查数字地址/长度及可变区间别名，不能证明任意地址的分配来源、内存权限或寿命，这些由可信调用方真实分配与只读映射承担。单段上限原1,048,576 B不变。

完整预期公开符号：hia_dual_coordinate_block_v1 与 b49_reciprocal_one_two_rne。后者完整u64参数/返回，不作为本功能门额外调用。两个含buffer的 helper仅内部调用。实际ELF inventory尚未执行。

## 输入头：384 B

前16字：

| byte | 内容 |
|---:|---|
|0|ASCII HDCBLK01 的little endian整数|
|8|version=1|
|16|dimension d，49或147|
|24|总行M，1..36364|
|32|本块n，1..512|
|40|本块起行first，0≤first<M，first+n≤M|
|48|当前sweep，0≤sweep<K|
|56|固定K，1..16|
|64|completed_before=sweep·M+first|
|72|arithmetic_profile=1|
|80|state_words=d+M|
|88|row_bytes=8(d+1)|
|96|精确input总字节|
|104|精确output总字节|
|112、120|均0|

后8个32字节binding依次为 exact_problem、run_contract、projected_ordered_rows、objective_v、initial_state、preceding_output、current_block_rows、owner_generation_profile 的 SHA256原字。仅初始状态的 preceding_output 为全0；其他绑定和非初始前驱不得全0。expected 长度必须恰为384且逐字等于整个输入头。此比较不自行证明哈希来源。

输入payload依次：
v[d]，x[d]，λ[M]，n行(A_i[d]随后b_i)。
总长度384+8(2d+M+n(d+1))。最坏899856 B。

v/x全部finite；λ全部finite且数值非负。初始 x与v逐字相同、λ为+0。每行A系数绝对值≤1；非零行含至少一个exact±1；b全部finite。所有输入检查在任何out store之前完成。

## 输出头与payload

前16字顺序：

magic=HDCOUT01、version=1、status、failure_stage、d、M、n、first、sweep、K、
completed_before、completed_in_call、attempted_in_call、next_first、next_sweep、failure_global_row。

没有失败时failure_global_row=2^64−1。随后256 B原样复制8个binding。

payload依次：x[d]、λ[M]、scratch[d]、n条128 B trace。
长度384+8(2d+M)+128n，最坏359184 B。

每条trace16字依次：
global_row、ordinal_in_call、trace_status、stage、dot_word、q_word、inverse_q_word、
residual_word、ratio_word、step_word、lambda_before_word、lambda_after_word、
component_index、failing_intermediate_word、reserved0、reserved1。

trace_status：0未尝试、1正常提交、2冗余零行、3零行矛盾、4数值拒绝。
component_index在正常/非分量错误时为2^64−1。
output先清零再初始化；未尝试trace全0。scalar数学字只有算法到达相应阶段才写。
scratch不是候选：它可能含上行暂存值，或失败行已经通过finite检查的分量前缀。

return/status=0只表示本块完成；next_sweep=K且next_first=0表示整个冻结计划用完，不表示问题可行。
return=10/11同时写对应status；x/λ保留最后正常提交的行前缀。错误行不计completed，但计attempted。

## 返回码及优先顺序

1. 先检查input最小长度和expected精确长度，失败2。
2. magic/version/profile/reserved/d错误为1。
3. M/n/sweep/K/块边界/精确长度/尺寸词错误为2。
4. completed计数或初始/前驱digest约定错误为6；384B expected不符为3，先于digest约定检查。
5. v/x/λ不finite或λ数值负为4；初始x/v或λ+0规则错为6。
6. 矩阵范围、非零行单位项或finite b错误为5。

上述1..6均不修改output任何字节。
10为zero A且b<0的结构矛盾；11为非finite中间量或computed q域异常。
failure_stage：1点积乘积，2点积累加，3residual，4ratio，5λ加法，
6step·a，7x加法，8computed q不在[1,d]。1/4/6和8在正确前提下理论上不应触发，仍明确拒绝。

执行未知、进程终止、输出不足、外部读写错误均不能由此ABI解释成成功。没有崩溃持久化或生产指针自动回滚承诺。

## 数据链与独立验收

新块承载完整旧x/λ，不能以输出摘要替代。可信调用方须把上一成功输出原字和下一输入状态逐字核对，核header的前驱hash及冻结完整row块；失败输出不能自动授权另一新调用。

实际32项功能请求将只调用目标入口，另外记录host fenv获取/恢复操作次数。任何RNE内部helper直接调用都算新增target预算，不藏在“参考”中。本源码包不启动该请求。

