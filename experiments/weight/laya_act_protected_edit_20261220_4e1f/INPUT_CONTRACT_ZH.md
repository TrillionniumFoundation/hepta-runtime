# 实际 ACT 捕获与候选合同

消费 `pocket_audit/export_action_inputs.py` 的 `wsp.fixed72.action-diagnostic-inputs.v1`。
完整输入 gzip/JSON SHA、解压 JSON SHA、逐行隐藏量及 logit SHA 分开核对。
固定 72×256 hidden，40 ACT 行、32 PRICE 保护行；base/parent effective head 2×256，bias 2，
完整源 F32 safetensors adapter，A 1×64、B 2×1，只编辑列 0..63。
候选保持原 header 和所有非 ACT 参数字节。

**ACT 行的 target_class 仍是原 PRICE 七分类标签，不能作为 ACT 监督。**
ACT 标签从 parent_correct 产生：true→ACT0，false→ESCALATE1。
PRICE 标签不进入 ACT 损失；其输入可用于检查 ACT 输出漂移。

## 数值图

分别重放未合并图 `F.linear(h, W, b) + F.linear(F.linear(h[:64], A), B)`，
以及 `M=W.index_add(1, arange(64), B@A)` 后的一次 `F.linear(h,M,b)`。
两个浮点图不保证逐字相同。测试包含合并时丢失更新及相同 BA 因子 gauge
造成内层下溢、未合并输出不同的具体反例。

独立参考用整数/Fraction 实现 IEEE32 最近偶数舍入、渐进下溢、分开的乘加。
它不调用 NumPy BLAS，也不宣称原 GPU 规约树等价。
可选 `--torch` 实际执行安装环境的两条 CPU Torch 图，保留版本、线程和 build 配置。
图语义 oracle 不冒充原部署源码执行：原接口需由 `load_pinned_module`
核对完整 SHA 后加载并实际调用；只读取或导入不是函数执行证据。

## 预算

分别记录因子词变化、post-storage 合并矩阵相对源的变化、相对真实 parent_effective 的变化。
原生 owner 的 A/B 词 L2 只约束传输；不能代替部署有效层相对 .005/全局 .0025。
全局约束还包括原 PRICE 两层已经占用的预算。
精确 F32 实数值门只是附加门，标记 `is_original_norm_report=false`；
原 F64 差/平方/归约/除法/平方根需执行部署 norm_report。

## 追加 sidecar

`--bindings` 需要完整 SHA，schema 为 `hepta.laya-act.bindings.v1`。
必需字段：capture_sha256；sources 中 resident_model/model/resident_action_v2_research
各自的 path/sha256；profile 的 path/sha256；parent_effective 的 tensor_sha256 和
head_manifest_sha256；global_norm。

global_norm 含 source_manifest_sha256、required_layer_names（model.act_head.2、
model.scorer.1、model.scorer.3）及 other_layers。其他两层每项包括 name、
parent_effective_f32le_b64、candidate_effective_f32le_b64 和各自完整 SHA。
缺少这些原件不宣称全局预算通过。

可选 decision_contract 指定 act_index=0、escalate_index=1、temperature、
probability_threshold、ood_margin_temperature_multiplier。
本轮完整取回三份部署源、integrity/tokenizer依赖及实际candidate/config绑定。
实际candidate的冻结profile为 `dde97cdc565f3e5b976fb4c2768a7dd15ea678dd0faa8dbba1520160912f82ed`，
T=2688.9150390625；阈值5/6、OOD倍数10来自已核对SHA的原始推理源。
Python sigmoid/阈值是独立 binary64 参考，不替代原部署 F64 softmax API。

## 原始部署函数验证器

`deployed_oracles.py` 从完整SHA核对后的原文件加载五个真实模块。
依次调用原 `MaskedActionLinear.forward`、`full_effective_weight`、
`v2_action_inference` 和 `TradingDecisionCell.norm_report`。
最后一个函数的轻量receiver包含完整三层适配器及实际父权重，未实例化编码器。

全局分母来自head_snapshot中768×768、1×768、2×256三张完整父矩阵。
冻结scorer base的可编辑行来自另存的实际base行；不可编辑行取父矩阵，
依据是原RowLoRALinear的明确行掩码只允许所列行改变。代码记录这一重建依据，
不声称本轮重新读取完整642MB checkpoint。原快照每个分片、拼接结果和manifest
均独立核对SHA；ACT base、bias、parent还与数字包再次逐字核对。

`build_torch_bundle.py` 冻结四臂、六个验证模块和完整输入，生成小于262144字节的私有脚本。
`run_torch_validation.py` 在现有PyTorch环境使用单线程CPU，无新编码器前向或优化器。
所有20项测试必须执行且无skip；原类和独立Torch图、合并/未合并、原GPU捕获分别比较。
CPU原函数重放不宣称原GPU逐字等价。完整三层预算通过仍不构成未来数据质量准入。

## 已有 owner 桥接

native_request_plan 只生成真实现有接口的请求，不执行。
已部署 h_weight_artifact_patch 为单 tensor；A/B 都变时不能将两请求标作原子 cohort。
多 tensor 请求使用已存在的 isolated owner `{"op":"patch","params":...}`，
绑定完整源 SHA、五项 identity、members、expected/replacement F32词、词传输半径，
training.policy=inference_only 与确定 request_id。外部恢复真实 binary/config/profile/ELF，
请求不能指定 backend/kernel。没有新 publisher/journal/alpha ledger。
restore 只接受真实返回 artifact ID，再检查整个恢复 adapter；本地字节相等不构成 native 调用证据。

## 运行

```sh
python -m unittest -v test_act_preflight.py
python act_preflight.py --input /实际/action_inputs.private.json.gz \
  --input-sha256 <原包摘要> --candidate /实际/candidate.safetensors \
  --candidate-sha256 <候选摘要> --output outputs/candidate.private.json
```

可加 --torch、预先冻结的 --protected-max-absolute、--owner-source-path、--owner-identity。
保护容差不自动选择。输出含私有参数/logit，保存为 private 原件，Git 只收代码与脱敏摘要。
72 行已曝光；回溯改进、软件通过、未来准入分开。quality_admission/production_eligible 始终 false。
