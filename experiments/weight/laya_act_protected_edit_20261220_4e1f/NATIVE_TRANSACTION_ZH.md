# 实际 ACT 原生事务驱动与证据边界

本补充提供纯标准库驱动，复用既有 Rust/HIA cohort owner；没有新建 publisher、artifact store、journal、模型算子或训练器。此文形成时驱动完成六项本地字节测试，四次原生调用是否成功须查看另外取得的实际执行回执。

源与 direct_unprotected 候选均为 9988 字节，SHA 分别为 `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0` 和 `5f1da94d498f58b5ee0159560841e8073a5185d6e4bb1a803e598a2d49042e9d`。只有 ACT A 的 64 个词和 B 的 2 个词改变，header 和四个 scorer tensor 保持原字节。

## 四次既有 owner 调用

固定顺序为 patch、同一 patch 请求重放、使用实际返回 artifact_id 的 restore、同一 restore 请求重放。每次最多 20 秒，全流程软上限 120 秒。沿用原 example 的 argv：owner、config、profile、准确 profile SHA、kernel；stdin 是单个完整 JSON 后 EOF。

驱动检查完整 candidate、完整 restored source、重放 artifact_id/reused 标记、HIA 返回码/66 个记录、原 source 不变和精确因子预算。失败保留已写请求及输出后退出，不用新键盲重试。请求包含实际参数字，保留于私有研究目录，不能提交到 Git。

原 owner 的 `weight_artifact_cohort.rs` 完整 29856 字节已独立回读，SHA 为 `97596c27b6ade6e9c95de4cd3e493b38643ec9aced303cf8d1093407dc8f172c`。restore 继承原 identity 与 member/global 半径，交换 expected/replacement 并重算精确预算，所以反向平方、词数和半径与正向相同。字段核对采用这份冻结源码。

## 因子传输预算与模型预算

| 项目 | 精确词差的最小包围 F64 半径 |
|---|---:|
| A，64 词 | 0.10111336745552414 |
| B，2 词 | 0.7212201143915761 |
| 合计，66 词 | 0.7282735519577749 |

Fraction 计算实际 F32 词差平方和，向上选择包围它的最小 F64 半径；同时记录以 2^-298 为单位的精确整数，与 native 回执核对。这个因子词预算不等于 post-storage BA 相对 parent 的 0.005 层预算或 0.0025 全局预算。模型预算来自另外完成的原 norm_report。

## 冻结与执行

`native_act_prepare_protocol.py` 只读取安装文件并 create-only 生成协议。它要求新 owner SHA 与实际完成的原 12-call `OWNER_QUALIFICATION.json` 一致，profile 的 kernel SHA 匹配实际库。旧 legacy owner 缺失的三项历史检查不能计入这 12 项。

生成器参数为 `--driver --root --owner --qualification --profile --kernel --source --candidate --source-binding --protocol --output`，路径均由真实安装填写。协议固定驱动、owner、资格回执、profile、kernel、两个输入、原 SOURCE_BINDINGS 和独立输出目录。五个 identity 分别绑定原源码清单、实际 tensor header、原 capture、原 objective 和新安装依赖文档。

审阅生成协议后，使用其真实 SHA 执行：

```text
python3 native_act_transaction.py --protocol PROTOCOL_PATH --protocol-sha256 ACTUAL_SHA256 --execute
```

未给 `--execute` 时只生成计划，不运行 owner；计划与执行都要求新的独立输出目录。不要先用同一目录 dry run 再误当执行重试。

测试仅使用已验证的私有文件：

```text
HEPTA_ACT_FIXTURE_DIR=/absolute/path/to/local_results python3 -m unittest -v test_native_act_transaction
```

六个行为检查覆盖完整候选、精确半径、错误输入身份、非有限/缺字节输入、native 预算不符、重复键/非有限 JSON。为支持显式私有 fixture 路径执行两次，共 12 次测试调用；两次均六通过、零 skip，无 native 或模型调用，详见 NATIVE_DRIVER_PREFLIGHT.json。

即使后续原生事务成功，也只关闭权重传输与恢复的软件合同。四臂 ACT=0、cost=0.5 的科学结果不会因此变好，quality_admission 仍需独立证据。
