# HIA 原生混合损失与尾部风险计算

日期：2026-12-21（America/New_York）。本增量针对实际Neuron评价中“逐世界CVaR改善、混合分布CVaR反而变差”的问题，把有界完整分布的均值与最坏尾部计算移入HIA。275/275个实际native检查通过，其中24个拒绝用例、192个随机有符号分布及第二轮完整16模型×2law的32个混合分布。全部原精确均值和CVaR都被转换后的向外区间包含。

| 结果 | 实测 |
|---|---:|
| 实际来源 | 64世界、2048个完整payoff PMF、32个等世界权重混合分布 |
| 支持点数 | 原PMF每个混合82–306；损失范围−1至1.8 |
| 新模型forward / BP /新场景 | 0 / 0 / 0 |
| 最大均值区间宽度 | 1.9184396841e−6 |
| 最大CVaR区间宽度 | 2.8539621363e−6 |
| 原生ELF | 26016B；SHA256 `8f4d7cb69a0f647a71fc11692cb5e3ae81bcf715accc331a32e99fc8d08e4388` |
| 275次native调用耗时 | 9,104,128ns，含ctypes，功能成本记录 |
| 全部准备、精确参考与执行 | 4.928CPU秒 / 10.915wall秒 |

研究场景已经曝光；本事件是对保存结果的算术资格，不是新的质量确认。没有以小误差区间代替统计置信区间，没有生产采用，也没有声明完整NDU目标已实现。

## ABI与溢出边界

`wsp_loss_tail_q20_v1(readbuf, mutbuf) -> u32`接收固定64B头部与有序的`(loss_word, mass)`数组。loss是二补码有符号Q20，绝对原始整数不超过2^23−1。整数质量总和M满足1≤M≤2^32；1≤行数≤8192，每行质量严格为正。尾部比例β=p/q，1≤p≤q≤256，允许分数在边界原子处分割质量。

数组按损失从大到小排序。尾部需要pM个质量单位，每行提供qm个单位；取min(remaining,qm)。正负损失累计分别使用u64：

\[
\sum|\ell_i|\,\mathrm{take}_i\le(2^{23}-1)\,256\,2^{32}<2^{63}.
\]

均值累计上界更小。比较、累计和除法均在已经验证的范围内，计算完全整数化。最终分别返回均值与CVaR的向下、向上Q20整数界；负数通过独立正负累计及商/余数处理，不能把向零截断当作向下舍入。

所有头部、范围、排序、非零质量、累计质量和完整尾部检查都完成后才写固定128B输出。尾部填满后仍验证其余行，因此末条非法记录不留下部分输出。错误码：1长度，2头部格式，3域范围，4损失范围，5质量，6排序。输出保留原字。

资格包含完整输入只读、外部缓冲区不重叠、输出前后canary、完整输出字比较、返回值高字、最大8192行、接近2^63累计、正负取整、分数边界及后部拒绝。构建使用固定Hepta commit `10ffde1cc407f6779fb42a575ddc14edc8a14b95` 的Python前端、HIA直接后端和GNU ld；没有LLVM或C/Rust代码生成。

## 从真实有理数PMF到有界整数输入

`saved_mixtures.py`逐个核对保存评价的完整manifest、64世界所有模型/law集合、每个PMF的总质量和root均值。按1/64权重混合，然后固定M=2^32，用largest remainder分配整数质量，原损失升序解决分数余数相同的情况。损失用Q20 ties-to-even量化。相同量化损失合并；整数质量为零的原子仍计入误差审计。

令原分布质量为p_i，量化后的质量为q_i，原损失为x_i，量化损失为y_i，定义

\[
\delta=\max_i|x_i-y_i|,\quad
T=\tfrac12\sum_i|p_i-q_i|,\quad
R=\max_i y_i-\min_i y_i.
\]

所有这些量在host用精确Fraction算出，原始无质量原子以外的完整支持都计入，不能只检查尾部。均值误差不超过δ+RT；最坏β尾部CVaR误差不超过δ+RT/β。将这两个界加到native向外舍入区间上即可得到原精确指标的包含区间。

证明首先把损失变化与质量变化分开。相同索引耦合下的逐点损失误差≤δ；均值和CVaR对这种L∞变化都是1-Lipschitz。对固定量化损失，期望变化≤RT。CVaR的变分式为

\[
\operatorname{CVaR}_\beta(Y)=\inf_{t\in[y_{\min},y_{\max}]}\bigl[t+\beta^{-1}\mathbb E(Y-t)_+\bigr].
\]

每个阈值处的正部函数值位于[0,R]，所以两个质量分布下目标差≤RT/β，取下确界保留此界。β是同一固定尾部比例；不能把两个不同β或任意非线性NDU视为这里的同一个指标。

## 实际结果的意义

第二轮64世界中，teacher为Adam3e−4/5000、ridge=1e−3的transport，independent逐世界平均CVaR差约−0.02138460，但混合CVaR差约+0.04684697。实际错误主要是聚合对象不同，远大于本次约微量级的数值误差。该native核使风险计算口径可以明确绑定，不能据此替代收益、调用成本或生产偏好配置。

来源的模型身份、真实rollout、环境law、聚合权重、单位、成本计价和事件去重仍由外层owner绑定。本函数验证输入分布的有限数值合同；不会证明输入是真实市场，也不会从未知价格生成一个全局NDU最优策略。

## 重放

```bash
python generate.py
python qualify.py --study /path/to/e6_transport_comparison_v1/fresh_evaluation \
  --compiler /path/to/Hepta --output /path/to/new-empty-qualification
```

所有expected和输入在首次native调用前冻结，源程序、helper和实际加载compiler文件保留完整hash。原始分布及所有binary用例在私有delta证据中；仓库提交源码、协议和资格聚合，不公开私有checkpoint。

## 当前live接口

新一轮正式`hia_describe`及`hia_read`已成功，不能沿用旧缓存请求的缺失venv错误来断言整个接口不可用。当前正式backend明确支持Core v1–v8，外部ABI为整数/bool标量、至多一个标量返回。本核使用v9固定宽度buffer操作及foreign buffer ABI，因此当前live契约不能直接导出它。新旧发现记录都保留；没有修改运行时权限、配置、schema标签或把v9冒充v8。
