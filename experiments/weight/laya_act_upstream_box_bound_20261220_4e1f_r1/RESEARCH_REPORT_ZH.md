# ACT 三层允许集的条件上游界：一次固定计算

## 已得到的结果

对原有固定 72 个保存状态，在允许 scorer.1/scorer.3 任意改变盒内统计量、ACT 有效末层前 64 列同时满足既定范数预算的理想实数图中，本事件给出统一 margin 上界。全部 72 行的阈值余量为正。**若整 256 维捕获 hidden 与对应理想 anchor 的 L2 误差不超过 1717，且所列理想图和有效编辑预算假设成立，则全部 72 行都不能达到 ACT 概率 5/6 所需的 margin。**

1717 是精确计算的允许误差下取整，不是测得的实际误差。本事件没有证明实际 GPU 图不可达，也没有产生修复候选、质量提升或新 OOS 结果。实际 F32 两因子及各 kernel 的舍入仍为后续 blocker。[推导与假设](PROOF_ZH.md) 给出完整论证，[RESULT.json](RESULT.json) 保存验收使用的精确分子/分母。

| 指标 | 固定计算结果（显示小数） |
|---|---:|
| 保存状态数 | 72 |
| 正阈值余量状态数 | 72 |
| T | 2688.9150390625 |
| 下阈值 T×8/5 | 4302.2640625 |
| max c0 | 2744.4107178512719849 |
| min(T×8/5−c0) | 1557.8533446487280151 |
| c1 | 0.9070711593247219 |
| min epsilon_allow | 1717.4543900265634213 |
| floor(min epsilon_allow) | 1717 |
| epsilon≤floor 严格安全（仅在所列假设下） | true |

核心形式是每行 m_new^*<=c0_i+c1*epsilon。由 log5>8/5 得到严格充分条件。输出小数不参与比较；脚本用 Fraction、128 位 dyadic 向上平方根及精确不等式判定。

## 为什么这比固定 hidden 分析覆盖更多

实际 ACT 输入为 768 维 pooled 加 top1、top1-top2、ent、k/255。scorer 的两个可编辑层会改变前三项统计量，继而改变 ACT hidden；detach 只切断梯度，不切断数值依赖。故旧固定 hidden 界不能直接覆盖完整三层允许集。

本事件读取固定 ACT 第一层 256×3 个 F16 尾列，利用 |delta f|<=(1,1,30)、GELU Lipschitz 5/4 得到 hidden 变化盒，再与末层范数球合并。其余 pooled/k 固定。采用 entropy<30 的界是为了覆盖实现中的有限 padding 概率；未假设 entropy<=1。

这一步不求新权重，也不以旧标签选择方向。它证明理想允许集内存在较大的条件排除余量，为后续真实舍入误差验证提供定量预算。它不处理修改 encoder、type embedding、可选 Transformer head 或 ACT 第一层的方案。

## 一次执行与成本

单次科学进程成功退出，内部计时 0.3525020279994351 秒 wall、0.34917921599999996 秒 CPU，峰值 RSS 27492 KiB。工具进程端到端等待 0.501577491 秒。Python 3.12.16、NumPy 2.3.5；NumPy 仅用于原 decoder，界计算没有 BLAS 矩阵运算。

明确计数：0 encoder/full-model forward、72 saved-hidden linear arithmetic rows、0 optimizer、0 new candidate、0 training update、0 live mutation、0 new trade。六个无数据平方根边界例与 log5 正项级数比较均通过。没有重跑、重启或按结果调整参数。第一次目录写入失败是瞬态 ENOSPC；那时尚无 scientific run，现有证据未删除。

## 冻结与真实依赖

原协议保留 SHA256 `4c08135b9c1887d6b88b201fc57146565e9c88fee58db690cc736273b862482c`。实现冻结 SHA256 `ee9892b29cd0c4b0fba346b7e9cb7756c980cb5eef1ed3290ed4481021a54480`。源脚本 SHA256 `b7974250855a809ec29d7e15d8d41c519032a12420926a1c5da1aa9c42c40a8c`。唯一运行原始汇总 SHA256 `85709c82ac0f3f8e7307a71b671f6aeb6de31d9d4e334fd9c6b034e4eb364750`。冻结信息见 [IMPLEMENTATION_FREEZE.json](IMPLEMENTATION_FREEZE.json)。

最小私有依赖是固定 72 行输入包、1536 字节 ACT 尾列、原 action_head_diagnostic.load 源码，以及用于身份核验的已部署 common.py；并不需要完整 643835514 字节基座或模型服务。输入/源码的前后 hash 均一致。私有逐行结果 SHA256 `a602c8d302cb12156f9e427febfdffa6c22bcdb521f400b439363974e494afc4`，132591 字节。

原协议字段 selected_numeric_data_loaded_before_protocol=false 措辞过强：原始 uint16 words 在协议前已经捕获，转换后数值/界分析在协议后开始。此处与 RESULT 明示 data_capture_preceded_protocol=true、bound_numeric_analysis_started_after_protocol=true，不称数据盲预注册；原协议没有回写。

## 复现入口与剩余 blocker

授权读者可使用私包中的固定依赖，把本目录作为 --public，并指定全新空 --private 目录：

```bash
python -B compute_upstream_box_bound.py \
  --public /path/to/public \
  --private /path/to/new-private-output \
  --input /path/to/action_inputs.private.json.gz \
  --loader /path/to/action_head_diagnostic.py \
  --tail /path/to/act_tail_columns.private.json \
  --common /path/to/common.py
```

复现时应复制冻结输入源码到新的事件，移除那份复制中的旧 RESULT 后执行；原事件及原 RESULT 必须保留不改。不可覆盖的 RUN_STARTED 文件阻止同一输出目录自动重跑。

下一项科学问题是给出 epsilon 的真实界，并将新图中的统计量、GELU、linear、低秩因子和 admission 数值误差统一纳入。当前结果并未执行这一步。fixed72 已暴露，不是 fresh holdout；任何端到端收益主张仍需独立数据和真实原 Actor 验收。
