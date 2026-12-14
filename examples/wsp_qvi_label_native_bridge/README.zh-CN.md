# QVI 标签保持域的 HIA margin 验收桥

状态：源码与11个原生调用、7个host拒绝用例的资格协议已冻结，尚未执行资格，也尚未验证实际QVI候选。本模块复用已合格的WSP28 HIA整数内核；没有重新编译HIA。

## 解决的接口问题

WSP28接受至多147项、系数绝对值≤1、delta绝对值≤1/16、rhs绝对值≤16。新的QVI问题有90个head坐标、实际序列化delta半径≤1，不能把其原始行直接传入旧ABI。

要证明 m+c·delta−tau≥0，取最小的2的整数次幂s，使 s≥max(1,max|c_i|,|m−tau|/256)。传入：

- rhs=(m−tau)/(16s)
- a_i=−c_i/s
- d_i=delta_i/16

内核计算 rhs−sum(a_i*d_i)，恰为原margin残差除以16s。三项输入范围和90≤147都满足已有内核合同。正缩放不改变符号；host使用Fraction向外编码，内核用整数计算所有区间乘积、求和与门槛比较。返回区间乘回16s即包住原残差。

弱比较使用0阈值；严格比较使用内核最小正网格2^-58。严格通过足以证明正margin，保守拒绝仅表示未获证书。很小的真正正margin也可能拒绝，不能把拒绝当作不可行证明。

## 资格范围

11个固定合成调用覆盖符号方向、正负残差、严格/非严格tie、最小正网格、低于网格的保守拒绝、90项、rhs边界及大数抵消；7个host拒绝覆盖空/超长/不等形数组、radius越界、隐式float、非bool strict、资源位数越界。所有返回区间另与已冻结Fraction参考核比较。

该资格不读取模型、私有数组，不运行LP/QP/forward，不生成候选，不能被计作新的模型质量实验。现有HIA image和API/contract/reference、build receipt都在实际加载前核对完整SHA。预定沿用ROG上已有31,848字节CPU内核，30秒上限；这不是占用GPU的训练任务。正式模型实验仍优先Colab/Kaggle。

## 候选使用边界

仅对调用者给定的精确缓存feature、parent margin、实际序列化delta和required margin提供行证书。模型/数据/行序身份必须由外层证明。每个R比较中，rival class小于true class时要求严格正值，较大时允许零；该映射不能靠内核猜测。

实际binary64前向可能有不同浮点加法误差。行证书不等于完整oracle first-argmax、CE、Brier、NDU或收益证明；这些保留独立实际门。桥不改候选、不选择目标、不改变QP、不触发采用或回滚服务。

`bridge.py`是host归一化层，`qualify.py`是固定合成验收程序；原生计算仍是WSP28的 `affine_margin.hepta`。这没有把Python协调层称为完整HIA子系统。
