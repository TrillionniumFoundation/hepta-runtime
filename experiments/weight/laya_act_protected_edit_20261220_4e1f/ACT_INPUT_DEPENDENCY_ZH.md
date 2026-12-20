# ACT 的 772 维输入与三层依赖：原安装源码核对

本补记来自 pocket4 实际部署的 Laya 包完整原字节，只读定位和哈希复核，没有导入模型、执行 encoder 或新增 forward。原 17 个 ACT 交付文件保持原字节；本补记不改变已完成实验的范围。

## 输入的准确含义

`common.py` 的 `DecisionModel.forward` 先得到 encoder 输出，加上问题类型 embedding，再经过可选的 Transformer head。该结果记为 `h`。前 768 维是 `h[:, 0].float()`，并非 scorer 输出。

每个选项的 marker 表示来自 `torch.gather(h, 1, idx)`。原文件 628–647 行的次序为：

```python
m = torch.gather(h, 1, idx)
logits = self.scorer(m).squeeze(-1).float()
logits = logits.masked_fill(~marker_mask, -1e4)
p = torch.softmax(logits.detach(), -1)
k = marker_mask.sum(-1).clamp(min=2).float()
ent = -(p * torch.log(p.clamp_min(1e-9))).sum(-1) / torch.log(k)
# top2 取 p 的两个最大概率；单槽时第二个概率补零。
feats = torch.stack([top2[:, 0], top2[:, 0] - top2[:, 1], ent, k / 255.0], -1)
```

四维依次为最大概率、第一与第二概率之差、上述归一化熵、有效选项数（下限为 2）除以 255。ACT 输入是 `torch.cat([h[:, 0].float(), feats], -1)`；随后经过固定 `Linear(772,256)`、固定 GELU 和允许更新的 `act_head.2`。

scorer 的结构是 `LayerNorm(768) → Linear(768,768) → GELU → Linear(768,1)`。原 resident profile 允许编辑 scorer.1 的前四行、scorer.3 的唯一一行，以及 ACT 末层前 64 列。完整三层预算已实测通过的四个候选只改变 ACT A/B，未覆盖三层联合变化。

## detach 的边界

`logits.detach()` 切断 ACT 损失通过统计量向 scorer 传播的自动微分路径；它不会冻结统计量的数值。编辑 scorer.1 或 scorer.3 后，重新执行模型可能改变前三个统计量，进而改变 ACT hidden256。当前 72×256 冻结回放没有执行这条路径。

固定 hidden、固定温度和门、末层 64 列预算下的不可达界，不是三层全部可编辑参数族的不可达证明。上游 scorer 的 ACT 数值影响集中于三个统计量通道，第 4 个通道对固定输入不变。该结构可用于单独研究统计量外域，但需要绑定固定 ACT 首层权重及实际算术。

## 可支持的后续推导

在理想实数 softmax 下，最大概率和 top1−top2 都位于 [0,1]。若 softmax 有 n 个槽、归一化分母采用 k，则截断 log 的熵不超过 log(n)/log(k)。当 n=k 时可用 1 作为上界；有 padding 时，mask 只把 logits 替换成 −10000，不能无条件将分布有效槽数等同 k。浮点 softmax、log、规约、GELU 和两个未合并 LoRA linear 仍需分别处理算术误差，源码公式本身不提供逐字等价证明。

可以对固定 768 维表示、固定 k 的三维统计量外域推导 ACT margin 上界。本文件只确认依赖和可用的实数结构，没有执行外域求解或新增模型质量实验，quality_admission 仍为 false。

## 原字节身份

| 文件 | 字节数 | SHA256 |
|---|---:|---|
| common.py | 49542 | 09367ede4c900fba2116e3dfdfe857dce63aa717e773b63f91051a1bc1191e7f |
| revisions.py | 7015 | 3d07822d231e94d7e22da0fbae89cac159b7525ff87c54efb72f10a09f7319bc |
| __init__.py | 6145 | ccccad93135410078b6df29b23eec8f8d26532757d72a4078b9ef1a4c41280e5 |

三个文件的 Git blob SHA 均与部署 `CODE_BLOBS` 中的既有固定值匹配，详见 `DEPLOYED_UPSTREAM_BINDINGS.json`。完整原源码保留在本地研究证据目录，本公共补记只发布结论、必要表达式和身份。

